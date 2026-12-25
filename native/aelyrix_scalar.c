/*
 * Portable C11 scalar reference engine for Aelyrix TinyScalarLM.
 * Matches src/aelyrix/model.py mathematically in IEEE-754 double precision.
 * Zero external dependencies beyond libc and libm (-std=c11 -O2 -Wall -Wextra -lm).
 *
 * Input format (flat ASCII produced by research/aelyrix-benchmarks/exp_eng_001_c_equiv.py):
 *   vocab_size d_model n_heads n_layers max_seq_len ff_mult seq_len repeats
 *   <seq_len integer token_ids>
 *   <tok_emb: vocab_size * d_model>
 *   <pos_emb: max_seq_len * d_model>
 *   For each layer:
 *     <norm1: d_model> <wq: d*d> <wk: d*d> <wv: d*d> <wo: d*d>
 *     <norm2: d_model> <w1: ff*d> <w2: d*ff>
 *   <final_norm: d_model>
 *
 * Output (stdout):
 *   MEDIAN_US <double>
 *   LOGITS <vocab_size space-separated doubles for the final sequence position>
 */
#define _POSIX_C_SOURCE 199309L

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef struct {
    double *norm1;
    double *wq;
    double *wk;
    double *wv;
    double *wo;
    double *norm2;
    double *w1;
    double *w2;
} Layer;

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e6 + (double)ts.tv_nsec * 1e-3;
}

static void *xmalloc(size_t n) {
    void *p = malloc(n);
    if (!p) {
        fprintf(stderr, "Allocation failed\n");
        exit(2);
    }
    return p;
}

static void read_doubles(FILE *fp, double *buf, size_t count) {
    for (size_t i = 0; i < count; ++i) {
        if (fscanf(fp, "%lf", &buf[i]) != 1) {
            fprintf(stderr, "Failed reading weight at index %zu\n", i);
            exit(3);
        }
    }
}

static void rmsnorm(const double *x, const double *w, double *out, int d) {
    double mean_sq = 0.0;
    for (int j = 0; j < d; ++j) {
        mean_sq += x[j] * x[j];
    }
    mean_sq /= (double)d;
    double inv = 1.0 / sqrt(mean_sq + 1e-6);
    for (int j = 0; j < d; ++j) {
        out[j] = x[j] * inv * w[j];
    }
}

static void matvec(const double *mat, const double *vec, double *out, int rows, int cols) {
    for (int r = 0; r < rows; ++r) {
        const double *row = mat + (size_t)r * (size_t)cols;
        double acc = 0.0;
        for (int c = 0; c < cols; ++c) {
            acc += row[c] * vec[c];
        }
        out[r] = acc;
    }
}

static void softmax(const double *in, double *out, int n) {
    double top = in[0];
    for (int i = 1; i < n; ++i) {
        if (in[i] > top) top = in[i];
    }
    double denom = 0.0;
    for (int i = 0; i < n; ++i) {
        out[i] = exp(in[i] - top);
        denom += out[i];
    }
    for (int i = 0; i < n; ++i) {
        out[i] /= denom;
    }
}

static double silu(double x) {
    if (x < -20.0) x = -20.0;
    if (x > 20.0) x = 20.0;
    return x / (1.0 + exp(-x));
}

static int cmp_double(const void *a, const void *b) {
    double da = *(const double *)a;
    double db = *(const double *)b;
    return (da > db) - (da < db);
}

static void forward_once(
    int vocab_size, int d, int n_heads, int n_layers, int max_seq_len, int ff,
    int seq_len, const int *tokens,
    const double *tok_emb, const double *pos_emb, const Layer *layers, const double *final_norm,
    double *hidden, double *normed, double *qs, double *ks, double *vs,
    double *concat, double *attn_tmp, double *scores, double *probs,
    double *ff_in, double *ff_out, double *last_logits
) {
    (void)max_seq_len;
    int head_dim = d / n_heads;
    double scale = 1.0 / sqrt((double)head_dim);

    for (int t = 0; t < seq_len; ++t) {
        int tid = tokens[t];
        for (int j = 0; j < d; ++j) {
            hidden[(size_t)t * d + j] = tok_emb[(size_t)tid * d + j] + pos_emb[(size_t)t * d + j];
        }
    }

    for (int l = 0; l < n_layers; ++l) {
        const Layer *ly = &layers[l];
        for (int t = 0; t < seq_len; ++t) {
            rmsnorm(hidden + (size_t)t * d, ly->norm1, normed + (size_t)t * d, d);
            matvec(ly->wq, normed + (size_t)t * d, qs + (size_t)t * d, d, d);
            matvec(ly->wk, normed + (size_t)t * d, ks + (size_t)t * d, d, d);
            matvec(ly->wv, normed + (size_t)t * d, vs + (size_t)t * d, d, d);
        }

        for (int t = 0; t < seq_len; ++t) {
            for (int h = 0; h < n_heads; ++h) {
                int start = h * head_dim;
                for (int s = 0; s <= t; ++s) {
                    double dot = 0.0;
                    for (int k = 0; k < head_dim; ++k) {
                        dot += qs[(size_t)t * d + start + k] * ks[(size_t)s * d + start + k];
                    }
                    scores[s] = dot * scale;
                }
                softmax(scores, probs, t + 1);
                for (int k = 0; k < head_dim; ++k) {
                    double ctx = 0.0;
                    for (int s = 0; s <= t; ++s) {
                        ctx += probs[s] * vs[(size_t)s * d + start + k];
                    }
                    concat[start + k] = ctx;
                }
            }
            matvec(ly->wo, concat, attn_tmp + (size_t)t * d, d, d);
        }

        for (int i = 0; i < seq_len * d; ++i) {
            hidden[i] += attn_tmp[i];
        }

        for (int t = 0; t < seq_len; ++t) {
            double *ht = hidden + (size_t)t * d;
            rmsnorm(ht, ly->norm2, normed + (size_t)t * d, d);
            matvec(ly->w1, normed + (size_t)t * d, ff_in, ff, d);
            for (int j = 0; j < ff; ++j) {
                ff_in[j] = silu(ff_in[j]);
            }
            matvec(ly->w2, ff_in, ff_out, d, ff);
            for (int j = 0; j < d; ++j) {
                ht[j] += ff_out[j];
            }
        }
    }

    rmsnorm(hidden + (size_t)(seq_len - 1) * d, final_norm, normed, d);
    matvec(tok_emb, normed, last_logits, vocab_size, d);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <fixture_path>\n", argv[0]);
        return 1;
    }
    FILE *fp = fopen(argv[1], "r");
    if (!fp) {
        perror("fopen");
        return 1;
    }

    int vocab_size, d, n_heads, n_layers, max_seq_len, ff_mult, seq_len, repeats;
    if (fscanf(fp, "%d %d %d %d %d %d %d %d",
               &vocab_size, &d, &n_heads, &n_layers, &max_seq_len, &ff_mult, &seq_len, &repeats) != 8) {
        fprintf(stderr, "Invalid header\n");
        fclose(fp);
        return 1;
    }
    if (vocab_size < 8 || d < 4 || n_heads < 1 || d % n_heads != 0 || n_layers < 1 ||
        seq_len < 1 || seq_len > max_seq_len || repeats < 1 || ff_mult < 1) {
        fprintf(stderr, "Invalid dimensions\n");
        fclose(fp);
        return 1;
    }
    int ff = d * ff_mult;

    int *tokens = (int *)xmalloc((size_t)seq_len * sizeof(int));
    for (int t = 0; t < seq_len; ++t) {
        if (fscanf(fp, "%d", &tokens[t]) != 1 || tokens[t] < 0 || tokens[t] >= vocab_size) {
            fprintf(stderr, "Invalid token id\n");
            fclose(fp);
            return 1;
        }
    }

    double *tok_emb = (double *)xmalloc((size_t)vocab_size * d * sizeof(double));
    double *pos_emb = (double *)xmalloc((size_t)max_seq_len * d * sizeof(double));
    read_doubles(fp, tok_emb, (size_t)vocab_size * d);
    read_doubles(fp, pos_emb, (size_t)max_seq_len * d);

    Layer *layers = (Layer *)xmalloc((size_t)n_layers * sizeof(Layer));
    for (int l = 0; l < n_layers; ++l) {
        layers[l].norm1 = (double *)xmalloc((size_t)d * sizeof(double));
        layers[l].wq = (double *)xmalloc((size_t)d * d * sizeof(double));
        layers[l].wk = (double *)xmalloc((size_t)d * d * sizeof(double));
        layers[l].wv = (double *)xmalloc((size_t)d * d * sizeof(double));
        layers[l].wo = (double *)xmalloc((size_t)d * d * sizeof(double));
        layers[l].norm2 = (double *)xmalloc((size_t)d * sizeof(double));
        layers[l].w1 = (double *)xmalloc((size_t)ff * d * sizeof(double));
        layers[l].w2 = (double *)xmalloc((size_t)d * ff * sizeof(double));
        read_doubles(fp, layers[l].norm1, (size_t)d);
        read_doubles(fp, layers[l].wq, (size_t)d * d);
        read_doubles(fp, layers[l].wk, (size_t)d * d);
        read_doubles(fp, layers[l].wv, (size_t)d * d);
        read_doubles(fp, layers[l].wo, (size_t)d * d);
        read_doubles(fp, layers[l].norm2, (size_t)d);
        read_doubles(fp, layers[l].w1, (size_t)ff * d);
        read_doubles(fp, layers[l].w2, (size_t)d * ff);
    }
    double *final_norm = (double *)xmalloc((size_t)d * sizeof(double));
    read_doubles(fp, final_norm, (size_t)d);
    fclose(fp);

    double *hidden = (double *)xmalloc((size_t)seq_len * d * sizeof(double));
    double *normed = (double *)xmalloc((size_t)seq_len * d * sizeof(double));
    double *qs = (double *)xmalloc((size_t)seq_len * d * sizeof(double));
    double *ks = (double *)xmalloc((size_t)seq_len * d * sizeof(double));
    double *vs = (double *)xmalloc((size_t)seq_len * d * sizeof(double));
    double *concat = (double *)xmalloc((size_t)d * sizeof(double));
    double *attn_tmp = (double *)xmalloc((size_t)seq_len * d * sizeof(double));
    double *scores = (double *)xmalloc((size_t)seq_len * sizeof(double));
    double *probs = (double *)xmalloc((size_t)seq_len * sizeof(double));
    double *ff_in = (double *)xmalloc((size_t)ff * sizeof(double));
    double *ff_out = (double *)xmalloc((size_t)d * sizeof(double));
    double *last_logits = (double *)xmalloc((size_t)vocab_size * sizeof(double));
    double *lats = (double *)xmalloc((size_t)repeats * sizeof(double));

    /* Warmup */
    forward_once(vocab_size, d, n_heads, n_layers, max_seq_len, ff, seq_len, tokens,
                 tok_emb, pos_emb, layers, final_norm,
                 hidden, normed, qs, ks, vs, concat, attn_tmp, scores, probs, ff_in, ff_out, last_logits);

    for (int r = 0; r < repeats; ++r) {
        double t0 = now_us();
        forward_once(vocab_size, d, n_heads, n_layers, max_seq_len, ff, seq_len, tokens,
                     tok_emb, pos_emb, layers, final_norm,
                     hidden, normed, qs, ks, vs, concat, attn_tmp, scores, probs, ff_in, ff_out, last_logits);
        lats[r] = now_us() - t0;
    }

    qsort(lats, (size_t)repeats, sizeof(double), cmp_double);
    double med = (repeats % 2 == 1)
        ? lats[repeats / 2]
        : 0.5 * (lats[repeats / 2 - 1] + lats[repeats / 2]);

    printf("MEDIAN_US %.3f\n", med);
    printf("LOGITS");
    for (int v = 0; v < vocab_size; ++v) {
        printf(" %.12g", last_logits[v]);
    }
    printf("\n");

    free(lats);
    free(last_logits);
    free(ff_out);
    free(ff_in);
    free(probs);
    free(scores);
    free(attn_tmp);
    free(concat);
    free(vs);
    free(ks);
    free(qs);
    free(normed);
    free(hidden);
    free(final_norm);
    for (int l = 0; l < n_layers; ++l) {
        free(layers[l].norm1);
        free(layers[l].wq);
        free(layers[l].wk);
        free(layers[l].wv);
        free(layers[l].wo);
        free(layers[l].norm2);
        free(layers[l].w1);
        free(layers[l].w2);
    }
    free(layers);
    free(pos_emb);
    free(tok_emb);
    free(tokens);
    return 0;
}
