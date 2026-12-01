#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cmath>
#include <vector>
#include <algorithm>
#include <numeric>
#include <mutex>

extern "C" {

// ============================================================================
// 1. CRC64-NVME (Reflected polynomial: 0x9A6C9329AC4BC9B5)
// ============================================================================
static uint64_t CRC64_TABLE[256];
static std::once_flag CRC64_ONCE;

static void init_crc64_table() {
    std::call_once(CRC64_ONCE, []() {
        const uint64_t poly = 0x9A6C9329AC4BC9B5ULL;
        for (uint64_t i = 0; i < 256; ++i) {
            uint64_t crc = i;
            for (int j = 0; j < 8; ++j) {
                if (crc & 1ULL)
                    crc = (crc >> 1) ^ poly;
                else
                    crc >>= 1;
            }
            CRC64_TABLE[i] = crc;
        }
    });
}

uint64_t reserv_crc64_nvme(const uint8_t* data, size_t len) {
    init_crc64_table();
    uint64_t crc = 0xFFFFFFFFFFFFFFFFULL;
    for (size_t i = 0; i < len; ++i) {
        uint8_t idx = static_cast<uint8_t>((crc ^ data[i]) & 0xFF);
        crc = (crc >> 8) ^ CRC64_TABLE[idx];
    }
    return crc ^ 0xFFFFFFFFFFFFFFFFULL;
}

// ============================================================================
// 2. FastCDC Content-Defined Chunking (Gear Rolling Hash with Normalization)
// ============================================================================
static uint64_t GEAR_TABLE[256];
static std::once_flag GEAR_ONCE;

static void init_gear_table() {
    std::call_once(GEAR_ONCE, []() {
        // Deterministic SplitMix64 table generation for Gear Rolling Hash
        uint64_t seed = 0x5245534552564344ULL; // "RESERVCD"
        for (int i = 0; i < 256; ++i) {
            uint64_t z = (seed += 0x9E3779B97F4A7C15ULL);
            z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
            z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
            GEAR_TABLE[i] = z ^ (z >> 31);
        }
    });
}

size_t reserv_fastcdc_chunk(
    const uint8_t* data,
    size_t len,
    uint32_t min_size,
    uint32_t avg_size,
    uint32_t max_size,
    uint64_t* out_boundaries,
    size_t max_boundaries
) {
    init_gear_table();
    if (len == 0 || max_boundaries == 0) return 0;
    if (min_size < 64) min_size = 64;
    if (avg_size <= min_size) avg_size = min_size * 2;
    if (max_size <= avg_size) max_size = avg_size * 2;

    // Calculate bit masks for normalized FastCDC (mask_s has +1 bit, mask_l has -1 bit)
    uint32_t bits = 0;
    uint32_t tmp = avg_size;
    while (tmp > 1) { tmp >>= 1; ++bits; }
    if (bits < 6) bits = 6;
    if (bits > 24) bits = 24;

    uint64_t mask_s = ((1ULL << (bits + 1)) - 1ULL) << 32;
    uint64_t mask_l = ((1ULL << (bits - 1)) - 1ULL) << 32;

    size_t count = 0;
    size_t offset = 0;

    while (offset < len && count < max_boundaries) {
        size_t remaining = len - offset;
        if (remaining <= min_size) {
            offset = len;
            out_boundaries[count++] = offset;
            break;
        }
        size_t limit = remaining < max_size ? remaining : max_size;
        size_t normal_size = avg_size < limit ? avg_size : limit;

        uint64_t fp = 0;
        size_t i = min_size;
        for (; i < normal_size; ++i) {
            fp = (fp << 1) + GEAR_TABLE[data[offset + i]];
            if ((fp & mask_s) == 0) {
                i += 1;
                goto cut_found;
            }
        }
        for (; i < limit; ++i) {
            fp = (fp << 1) + GEAR_TABLE[data[offset + i]];
            if ((fp & mask_l) == 0) {
                i += 1;
                goto cut_found;
            }
        }
        i = limit;
    cut_found:
        offset += i;
        out_boundaries[count++] = offset;
    }
    return count;
}

// ============================================================================
// 3. 24-Feature Vector Extractor + 64-bit SimHash
// ============================================================================
void reserv_extract_features(
    const uint8_t* data,
    size_t len,
    uint64_t total_file_size,
    uint32_t magic_class_id,
    uint32_t container_sub_type,
    double* out_features_24,
    uint64_t* out_simhash
) {
    init_gear_table();
    for (int i = 0; i < 24; ++i) out_features_24[i] = 0.0;
    *out_simhash = 0;

    out_features_24[0] = static_cast<double>(magic_class_id);
    out_features_24[1] = static_cast<double>(container_sub_type);
    out_features_24[2] = std::log10(static_cast<double>(total_file_size) + 1.0);

    if (len == 0) return;

    uint64_t counts[256] = {0};
    uint64_t delta1_counts[256] = {0};
    // Compact bigram buckets: 64x64 to stay in L1 cache (16 KB)
    uint32_t bigram64[64][64];
    std::memset(bigram64, 0, sizeof(bigram64));

    uint64_t null_count = 0;
    uint64_t ascii_count = 0;
    uint64_t utf8_mb_bytes = 0;
    uint64_t rle_runs = 1;
    uint64_t x86_e8e9_hits = 0;
    uint64_t json_xml_tokens = 0;

    int32_t sim_accum[64] = {0};

    double sum_x = 0.0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = data[i];
        counts[b]++;
        sum_x += static_cast<double>(b);

        if (b == 0) null_count++;
        if ((b >= 0x20 && b <= 0x7E) || b == 0x09 || b == 0x0A || b == 0x0D) {
            ascii_count++;
        }
        if (i > 0) {
            uint8_t prev = data[i - 1];
            uint8_t d1 = static_cast<uint8_t>(b - prev);
            delta1_counts[d1]++;
            bigram64[prev >> 2][b >> 2]++;
            if (b != prev) rle_runs++;

            // SimHash update on 3-gram
            if (i >= 2 && (i & 3) == 0) {
                uint64_t h = GEAR_TABLE[data[i - 2]] ^ (GEAR_TABLE[prev] << 1) ^ (GEAR_TABLE[b] << 2);
                for (int bit = 0; bit < 64; ++bit) {
                    sim_accum[bit] += (h & (1ULL << bit)) ? 1 : -1;
                }
            }
        }
        // Valid UTF-8 multi-byte sequence check (2-byte, 3-byte, 4-byte)
        if (b >= 0xC2 && b <= 0xDF && i + 1 < len && (data[i + 1] & 0xC0) == 0x80) {
            utf8_mb_bytes += 2;
        } else if ((b & 0xF0) == 0xE0 && i + 2 < len &&
                   (data[i + 1] & 0xC0) == 0x80 && (data[i + 2] & 0xC0) == 0x80) {
            utf8_mb_bytes += 3;
        } else if (b >= 0xF0 && b <= 0xF4 && i + 3 < len &&
                   (data[i + 1] & 0xC0) == 0x80 && (data[i + 2] & 0xC0) == 0x80 &&
                   (data[i + 3] & 0xC0) == 0x80) {
            utf8_mb_bytes += 4;
        }
        // x86 CALL/JMP (0xE8 / 0xE9) with plausible 32-bit relative offset
        if ((b == 0xE8 || b == 0xE9) && i + 4 < len) {
            int32_t rel = static_cast<int32_t>(
                static_cast<uint32_t>(data[i + 1]) |
                (static_cast<uint32_t>(data[i + 2]) << 8) |
                (static_cast<uint32_t>(data[i + 3]) << 16) |
                (static_cast<uint32_t>(data[i + 4]) << 24)
            );
            int64_t abs_target = static_cast<int64_t>(i) + 5 + rel;
            if (abs_target >= 0 && abs_target < static_cast<int64_t>(total_file_size + 65536)) {
                x86_e8e9_hits++;
            }
        }
        // JSON / XML structural tokens
        if (i + 1 < len) {
            uint8_t n = data[i + 1];
            if ((b == '{' && n == '"') || (b == '"' && n == ':') ||
                (b == '<' && n == '/') || (b == '/' && n == '>')) {
                json_xml_tokens++;
            }
        }
    }

    double dlen = static_cast<double>(len);
    out_features_24[3] = static_cast<double>(null_count) / dlen;
    out_features_24[4] = static_cast<double>(ascii_count) / dlen;

    // Shannon Entropy H0 and Chi-square
    double h0 = 0.0;
    double expected = dlen / 256.0;
    double chi2 = 0.0;
    int unique_bytes = 0;
    for (int b = 0; b < 256; ++b) {
        if (counts[b] > 0) {
            unique_bytes++;
            double p = static_cast<double>(counts[b]) / dlen;
            h0 -= p * std::log2(p);
        }
        double diff = static_cast<double>(counts[b]) - expected;
        chi2 += (diff * diff) / (expected > 0.0 ? expected : 1.0);
    }
    out_features_24[5] = h0;

    // Conditional Entropy H1 approximation via 64x64 quantized bigrams + local refinement
    double h1 = 0.0;
    if (len > 1) {
        double dlen1 = static_cast<double>(len - 1);
        for (int a = 0; a < 64; ++a) {
            uint64_t row_sum = 0;
            for (int b = 0; b < 64; ++b) row_sum += bigram64[a][b];
            if (row_sum > 0) {
                double pa = static_cast<double>(row_sum) / dlen1;
                double row_h = 0.0;
                for (int b = 0; b < 64; ++b) {
                    if (bigram64[a][b] > 0) {
                        double p_b_given_a = static_cast<double>(bigram64[a][b]) / static_cast<double>(row_sum);
                        row_h -= p_b_given_a * std::log2(p_b_given_a);
                    }
                }
                h1 += pa * row_h;
            }
        }
        // Scale 6-bit entropy back to 8-bit scale bounded by H0
        h1 = std::min(h0, h1 * (8.0 / 6.0));
    }
    out_features_24[6] = h1;
    out_features_24[7] = std::max(0.0, h0 - h1);
    out_features_24[8] = chi2;
    out_features_24[9] = static_cast<double>(unique_bytes) / 256.0;
    out_features_24[10] = std::min(1.0, static_cast<double>(utf8_mb_bytes) / dlen);

    // Autocorrelations R(1), R(2), R(4), R(8)
    double mean = sum_x / dlen;
    double var = 0.0;
    for (size_t i = 0; i < len; ++i) {
        double d = static_cast<double>(data[i]) - mean;
        var += d * d;
    }
    const int lags[4] = {1, 2, 4, 8};
    for (int li = 0; li < 4; ++li) {
        int k = lags[li];
        if (var > 1e-9 && len > static_cast<size_t>(k)) {
            double cov = 0.0;
            for (size_t i = k; i < len; ++i) {
                cov += (static_cast<double>(data[i]) - mean) * (static_cast<double>(data[i - k]) - mean);
            }
            out_features_24[11 + li] = cov / var;
        } else {
            out_features_24[11 + li] = 0.0;
        }
    }

    // Delta-1 Entropy (f_16)
    double h_delta1 = 0.0;
    if (len > 1) {
        double dlen1 = static_cast<double>(len - 1);
        for (int b = 0; b < 256; ++b) {
            if (delta1_counts[b] > 0) {
                double p = static_cast<double>(delta1_counts[b]) / dlen1;
                h_delta1 -= p * std::log2(p);
            }
        }
    }
    out_features_24[15] = h_delta1;
    out_features_24[16] = dlen / static_cast<double>(rle_runs);
    out_features_24[17] = static_cast<double>(x86_e8e9_hits) / dlen;

    // Delimiter regularity across non-empty lines (f_19)
    uint64_t line_count = 0;
    double sum_delims = 0.0;
    double sum_sq_delims = 0.0;
    uint32_t cur_delims = 0;
    uint32_t cur_line_chars = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = data[i];
        if (b == '\r') continue;
        if (b == '\n') {
            if (cur_line_chars > 0) {
                line_count++;
                sum_delims += cur_delims;
                sum_sq_delims += static_cast<double>(cur_delims) * cur_delims;
            }
            cur_delims = 0;
            cur_line_chars = 0;
        } else {
            cur_line_chars++;
            if (b == ',' || b == '\t' || b == ';' || b == '|') cur_delims++;
        }
    }
    if (cur_line_chars > 0) {
        line_count++;
        sum_delims += cur_delims;
        sum_sq_delims += static_cast<double>(cur_delims) * cur_delims;
    }
    if (line_count >= 2 && sum_delims > 0) {
        double mean_d = sum_delims / static_cast<double>(line_count);
        double var_d = (sum_sq_delims / static_cast<double>(line_count)) - (mean_d * mean_d);
        out_features_24[18] = 1.0 / (1.0 + std::max(0.0, var_d));
    } else {
        out_features_24[18] = 0.0;
    }

    out_features_24[19] = static_cast<double>(json_xml_tokens) / dlen;

    uint64_t simhash = 0;
    for (int bit = 0; bit < 64; ++bit) {
        if (sim_accum[bit] > 0) simhash |= (1ULL << bit);
    }
    *out_simhash = simhash;
}

// ============================================================================
// 4. BCJ x86 Reversible E8/E9 Filter (+ current_pos + 5 / - current_pos - 5)
//    Uses 24-bit modular offset transformation when MSB in {0x00, 0xFF},
//    preserving the MSB byte so forward & inverse scan predicates are 100% identical.
// ============================================================================
void reserv_bcj_x86_forward(const uint8_t* in, size_t len, uint8_t* out) {
    if (in != out) std::memcpy(out, in, len);
    if (len < 5) return;
    size_t limit = len - 4;
    for (size_t i = 0; i < limit; ++i) {
        if (out[i] == 0xE8 || out[i] == 0xE9) {
            uint8_t msb = out[i + 4];
            if (msb == 0x00 || msb == 0xFF) {
                uint32_t low24 = static_cast<uint32_t>(out[i + 1]) |
                                 (static_cast<uint32_t>(out[i + 2]) << 8) |
                                 (static_cast<uint32_t>(out[i + 3]) << 16);
                uint32_t abs24 = (low24 + static_cast<uint32_t>(i) + 5U) & 0xFFFFFFU;
                out[i + 1] = static_cast<uint8_t>(abs24 & 0xFF);
                out[i + 2] = static_cast<uint8_t>((abs24 >> 8) & 0xFF);
                out[i + 3] = static_cast<uint8_t>((abs24 >> 16) & 0xFF);
                out[i + 4] = msb;
                i += 4;
            }
        }
    }
}

void reserv_bcj_x86_inverse(const uint8_t* in, size_t len, uint8_t* out) {
    if (in != out) std::memcpy(out, in, len);
    if (len < 5) return;
    size_t limit = len - 4;
    for (size_t i = 0; i < limit; ++i) {
        if (out[i] == 0xE8 || out[i] == 0xE9) {
            uint8_t msb = out[i + 4];
            if (msb == 0x00 || msb == 0xFF) {
                uint32_t abs24 = static_cast<uint32_t>(out[i + 1]) |
                                 (static_cast<uint32_t>(out[i + 2]) << 8) |
                                 (static_cast<uint32_t>(out[i + 3]) << 16);
                uint32_t low24 = (abs24 - static_cast<uint32_t>(i) - 5U) & 0xFFFFFFU;
                out[i + 1] = static_cast<uint8_t>(low24 & 0xFF);
                out[i + 2] = static_cast<uint8_t>((low24 >> 8) & 0xFF);
                out[i + 3] = static_cast<uint8_t>((low24 >> 16) & 0xFF);
                out[i + 4] = msb;
                i += 4;
            }
        }
    }
}

// ============================================================================
// 5. ARM64 Branch Link (BL: 0x94000000..0x97FFFFFF) Reversible Filter
// ============================================================================
void reserv_arm64_bl_forward(const uint8_t* in, size_t len, uint8_t* out) {
    if (in != out) std::memcpy(out, in, len);
    size_t aligned = len & ~static_cast<size_t>(3);
    for (size_t i = 0; i < aligned; i += 4) {
        uint32_t insn = static_cast<uint32_t>(out[i]) |
                        (static_cast<uint32_t>(out[i + 1]) << 8) |
                        (static_cast<uint32_t>(out[i + 2]) << 16) |
                        (static_cast<uint32_t>(out[i + 3]) << 24);
        if ((insn & 0xFC000000U) == 0x94000000U) {
            uint32_t imm26 = insn & 0x03FFFFFFU;
            uint32_t abs26 = (imm26 + static_cast<uint32_t>(i >> 2)) & 0x03FFFFFFU;
            uint32_t patched = 0x94000000U | abs26;
            out[i]     = static_cast<uint8_t>(patched & 0xFF);
            out[i + 1] = static_cast<uint8_t>((patched >> 8) & 0xFF);
            out[i + 2] = static_cast<uint8_t>((patched >> 16) & 0xFF);
            out[i + 3] = static_cast<uint8_t>((patched >> 24) & 0xFF);
        }
    }
}

void reserv_arm64_bl_inverse(const uint8_t* in, size_t len, uint8_t* out) {
    if (in != out) std::memcpy(out, in, len);
    size_t aligned = len & ~static_cast<size_t>(3);
    for (size_t i = 0; i < aligned; i += 4) {
        uint32_t insn = static_cast<uint32_t>(out[i]) |
                        (static_cast<uint32_t>(out[i + 1]) << 8) |
                        (static_cast<uint32_t>(out[i + 2]) << 16) |
                        (static_cast<uint32_t>(out[i + 3]) << 24);
        if ((insn & 0xFC000000U) == 0x94000000U) {
            uint32_t abs26 = insn & 0x03FFFFFFU;
            uint32_t imm26 = (abs26 - static_cast<uint32_t>(i >> 2)) & 0x03FFFFFFU;
            uint32_t patched = 0x94000000U | imm26;
            out[i]     = static_cast<uint8_t>(patched & 0xFF);
            out[i + 1] = static_cast<uint8_t>((patched >> 8) & 0xFF);
            out[i + 2] = static_cast<uint8_t>((patched >> 16) & 0xFF);
            out[i + 3] = static_cast<uint8_t>((patched >> 24) & 0xFF);
        }
    }
}

// ============================================================================
// 6. Byte-Plane Shuffle & Unshuffle (Element size = 2, 4, 8)
// ============================================================================
void reserv_byte_shuffle_forward(const uint8_t* in, size_t len, uint8_t elem_bytes, uint8_t* out) {
    if (elem_bytes <= 1 || len < elem_bytes) {
        if (in != out) std::memcpy(out, in, len);
        return;
    }
    size_t count = len / elem_bytes;
    size_t aligned_len = count * elem_bytes;
    for (size_t e = 0; e < count; ++e) {
        for (uint8_t b = 0; b < elem_bytes; ++b) {
            out[b * count + e] = in[e * elem_bytes + b];
        }
    }
    if (aligned_len < len) {
        std::memcpy(out + aligned_len, in + aligned_len, len - aligned_len);
    }
}

void reserv_byte_shuffle_inverse(const uint8_t* in, size_t len, uint8_t elem_bytes, uint8_t* out) {
    if (elem_bytes <= 1 || len < elem_bytes) {
        if (in != out) std::memcpy(out, in, len);
        return;
    }
    size_t count = len / elem_bytes;
    size_t aligned_len = count * elem_bytes;
    for (size_t e = 0; e < count; ++e) {
        for (uint8_t b = 0; b < elem_bytes; ++b) {
            out[e * elem_bytes + b] = in[b * count + e];
        }
    }
    if (aligned_len < len) {
        std::memcpy(out + aligned_len, in + aligned_len, len - aligned_len);
    }
}

// ============================================================================
// 7. Stride Delta Filter (stride = 1..16)
// ============================================================================
void reserv_delta_forward(const uint8_t* in, size_t len, uint8_t stride, uint8_t* out) {
    if (stride == 0) stride = 1;
    for (size_t i = 0; i < len; ++i) {
        if (i < stride) out[i] = in[i];
        else out[i] = static_cast<uint8_t>(in[i] - in[i - stride]);
    }
}

void reserv_delta_inverse(const uint8_t* in, size_t len, uint8_t stride, uint8_t* out) {
    if (stride == 0) stride = 1;
    for (size_t i = 0; i < len; ++i) {
        if (i < stride) out[i] = in[i];
        else out[i] = static_cast<uint8_t>(in[i] + out[i - stride]);
    }
}

// ============================================================================
// 8. Mid-Side Stereo Audio PCM16 Lifting (Bit-Exact Bijective)
//    Forward: S = L - R; M = R + (S >> 1)
//    Inverse: R = M - (S >> 1); L = R + S
// ============================================================================
void reserv_mid_side_pcm16_forward(const uint8_t* in, size_t len, uint8_t* out) {
    size_t frames = len / 4; // 2 channels * 2 bytes (int16 LE)
    size_t aligned = frames * 4;
    for (size_t i = 0; i < aligned; i += 4) {
        uint16_t u_left  = static_cast<uint16_t>(in[i]) | (static_cast<uint16_t>(in[i + 1]) << 8);
        uint16_t u_right = static_cast<uint16_t>(in[i + 2]) | (static_cast<uint16_t>(in[i + 3]) << 8);
        uint16_t u_s = static_cast<uint16_t>(u_left - u_right);
        int16_t s16 = static_cast<int16_t>(u_s);
        uint16_t u_m = static_cast<uint16_t>(u_right + static_cast<uint16_t>(s16 >> 1));
        out[i]     = static_cast<uint8_t>(u_m & 0xFF);
        out[i + 1] = static_cast<uint8_t>((u_m >> 8) & 0xFF);
        out[i + 2] = static_cast<uint8_t>(u_s & 0xFF);
        out[i + 3] = static_cast<uint8_t>((u_s >> 8) & 0xFF);
    }
    if (aligned < len) {
        std::memcpy(out + aligned, in + aligned, len - aligned);
    }
}

void reserv_mid_side_pcm16_inverse(const uint8_t* in, size_t len, uint8_t* out) {
    size_t frames = len / 4;
    size_t aligned = frames * 4;
    for (size_t i = 0; i < aligned; i += 4) {
        uint16_t u_m = static_cast<uint16_t>(in[i]) | (static_cast<uint16_t>(in[i + 1]) << 8);
        uint16_t u_s = static_cast<uint16_t>(in[i + 2]) | (static_cast<uint16_t>(in[i + 3]) << 8);
        // Reconstruct signed 17-bit difference S or modular int16 pair
        // Notice: in modular 16-bit arithmetic:
        // R = (u_m - (int16_t(u_s) >> 1)) mod 2^16, L = (R + u_s) mod 2^16
        int16_t s16 = static_cast<int16_t>(u_s);
        uint16_t right = static_cast<uint16_t>(u_m - static_cast<uint16_t>(s16 >> 1));
        uint16_t left  = static_cast<uint16_t>(right + u_s);
        out[i]     = static_cast<uint8_t>(left & 0xFF);
        out[i + 1] = static_cast<uint8_t>((left >> 8) & 0xFF);
        out[i + 2] = static_cast<uint8_t>(right & 0xFF);
        out[i + 3] = static_cast<uint8_t>((right >> 8) & 0xFF);
    }
    if (aligned < len) {
        std::memcpy(out + aligned, in + aligned, len - aligned);
    }
}

// ============================================================================
// 9. YCgCo-R Reversible Color Transform on 24-bit RGB / 32-bit RGBA Buffers
// ============================================================================
void reserv_ycgco_r_forward(const uint8_t* in, size_t len, uint8_t* out) {
    size_t pixels = len / 3;
    size_t aligned = pixels * 3;
    for (size_t i = 0; i < aligned; i += 3) {
        uint8_t r = in[i];
        uint8_t g = in[i + 1];
        uint8_t b = in[i + 2];
        uint8_t co = static_cast<uint8_t>(r - b);
        uint8_t t  = static_cast<uint8_t>(b + (static_cast<int8_t>(co) >> 1));
        uint8_t cg = static_cast<uint8_t>(g - t);
        uint8_t y  = static_cast<uint8_t>(t + (static_cast<int8_t>(cg) >> 1));
        out[i]     = y;
        out[i + 1] = cg;
        out[i + 2] = co;
    }
    if (aligned < len) {
        std::memcpy(out + aligned, in + aligned, len - aligned);
    }
}

void reserv_ycgco_r_inverse(const uint8_t* in, size_t len, uint8_t* out) {
    size_t pixels = len / 3;
    size_t aligned = pixels * 3;
    for (size_t i = 0; i < aligned; i += 3) {
        uint8_t y  = in[i];
        uint8_t cg = in[i + 1];
        uint8_t co = in[i + 2];
        uint8_t t = static_cast<uint8_t>(y - (static_cast<int8_t>(cg) >> 1));
        uint8_t g = static_cast<uint8_t>(cg + t);
        uint8_t b = static_cast<uint8_t>(t - (static_cast<int8_t>(co) >> 1));
        uint8_t r = static_cast<uint8_t>(b + co);
        out[i]     = r;
        out[i + 1] = g;
        out[i + 2] = b;
    }
    if (aligned < len) {
        std::memcpy(out + aligned, in + aligned, len - aligned);
    }
}

// ============================================================================
// 10. RISC-V JAL (opcode 0x6F) Reversible Branch Filter
// ============================================================================
void reserv_riscv_jal_forward(const uint8_t* in, size_t len, uint8_t* out) {
    if (in != out) std::memcpy(out, in, len);
    size_t aligned = len & ~static_cast<size_t>(3);
    for (size_t i = 0; i < aligned; i += 4) {
        uint32_t insn = static_cast<uint32_t>(out[i]) |
                        (static_cast<uint32_t>(out[i + 1]) << 8) |
                        (static_cast<uint32_t>(out[i + 2]) << 16) |
                        (static_cast<uint32_t>(out[i + 3]) << 24);
        if ((insn & 0x7FU) == 0x6FU) {
            uint32_t imm20 = (insn >> 12) & 0xFFFFFU;
            uint32_t abs20 = (imm20 + static_cast<uint32_t>(i >> 2)) & 0xFFFFFU;
            uint32_t patched = (insn & 0xFFFU) | (abs20 << 12);
            out[i]     = static_cast<uint8_t>(patched & 0xFF);
            out[i + 1] = static_cast<uint8_t>((patched >> 8) & 0xFF);
            out[i + 2] = static_cast<uint8_t>((patched >> 16) & 0xFF);
            out[i + 3] = static_cast<uint8_t>((patched >> 24) & 0xFF);
        }
    }
}

void reserv_riscv_jal_inverse(const uint8_t* in, size_t len, uint8_t* out) {
    if (in != out) std::memcpy(out, in, len);
    size_t aligned = len & ~static_cast<size_t>(3);
    for (size_t i = 0; i < aligned; i += 4) {
        uint32_t insn = static_cast<uint32_t>(out[i]) |
                        (static_cast<uint32_t>(out[i + 1]) << 8) |
                        (static_cast<uint32_t>(out[i + 2]) << 16) |
                        (static_cast<uint32_t>(out[i + 3]) << 24);
        if ((insn & 0x7FU) == 0x6FU) {
            uint32_t abs20 = (insn >> 12) & 0xFFFFFU;
            uint32_t imm20 = (abs20 - static_cast<uint32_t>(i >> 2)) & 0xFFFFFU;
            uint32_t patched = (insn & 0xFFFU) | (imm20 << 12);
            out[i]     = static_cast<uint8_t>(patched & 0xFF);
            out[i + 1] = static_cast<uint8_t>((patched >> 8) & 0xFF);
            out[i + 2] = static_cast<uint8_t>((patched >> 16) & 0xFF);
            out[i + 3] = static_cast<uint8_t>((patched >> 24) & 0xFF);
        }
    }
}

// ============================================================================
// 11. Burrows-Wheeler Transform (BWT) + Move-To-Front (MTF) per Block
// ============================================================================
uint32_t reserv_bwt_mtf_forward(const uint8_t* in, size_t len, uint8_t* out) {
    if (len == 0) return 0;
    if (len == 1) {
        uint8_t sym = in[0];
        out[0] = sym;
        return 0;
    }

    // Fast path for uniform constant blocks (O(N))
    bool all_same = true;
    const uint8_t first_byte = in[0];
    for (size_t i = 1; i < len; ++i) {
        if (in[i] != first_byte) {
            all_same = false;
            break;
        }
    }
    if (all_same) {
        out[0] = first_byte;
        std::memset(out + 1, 0, len - 1);
        return 0;
    }

    // O(N log N) prefix-doubling cyclic suffix array construction via counting sort
    const uint32_t n = static_cast<uint32_t>(len);
    std::vector<uint32_t> sa(n);
    std::vector<uint32_t> tmp_sa(n);
    std::vector<uint32_t> rk(n);
    std::vector<uint32_t> tmp_rk(n);

    uint32_t cnt256[256] = {0};
    for (uint32_t i = 0; i < n; ++i) {
        cnt256[in[i]]++;
    }
    for (int c = 1; c < 256; ++c) {
        cnt256[c] += cnt256[c - 1];
    }
    for (uint32_t i = n; i > 0; --i) {
        uint32_t idx = i - 1;
        sa[--cnt256[in[idx]]] = idx;
    }

    rk[sa[0]] = 0;
    uint32_t classes = 1;
    for (uint32_t i = 1; i < n; ++i) {
        if (in[sa[i]] != in[sa[i - 1]]) {
            ++classes;
        }
        rk[sa[i]] = classes - 1;
    }

    std::vector<uint32_t> cnt(n);
    for (uint32_t h = 1; h < n && classes < n; h <<= 1) {
        for (uint32_t i = 0; i < n; ++i) {
            uint32_t prev = sa[i] + n - h;
            if (prev >= n) prev -= n;
            tmp_sa[i] = prev;
        }

        std::fill(cnt.begin(), cnt.begin() + classes, 0U);
        for (uint32_t i = 0; i < n; ++i) {
            cnt[rk[tmp_sa[i]]]++;
        }
        for (uint32_t c = 1; c < classes; ++c) {
            cnt[c] += cnt[c - 1];
        }
        for (uint32_t i = n; i > 0; --i) {
            uint32_t s = tmp_sa[i - 1];
            sa[--cnt[rk[s]]] = s;
        }

        tmp_rk[sa[0]] = 0;
        classes = 1;
        for (uint32_t i = 1; i < n; ++i) {
            uint32_t cur = sa[i];
            uint32_t prev = sa[i - 1];
            uint32_t cur2 = cur + h;
            if (cur2 >= n) cur2 -= n;
            uint32_t prev2 = prev + h;
            if (prev2 >= n) prev2 -= n;
            if (rk[cur] != rk[prev] || rk[cur2] != rk[prev2]) {
                ++classes;
            }
            tmp_rk[cur] = classes - 1;
        }
        rk.swap(tmp_rk);
    }

    // Break ties among identical cyclic rotations deterministically by starting index
    if (classes < n) {
        uint32_t i = 0;
        while (i < n) {
            uint32_t j = i + 1;
            while (j < n && rk[sa[j]] == rk[sa[i]]) {
                ++j;
            }
            if (j - i > 1) {
                std::sort(sa.begin() + i, sa.begin() + j);
            }
            i = j;
        }
    }

    uint32_t primary_index = 0;
    uint8_t mtf[256];
    for (int i = 0; i < 256; ++i) mtf[i] = static_cast<uint8_t>(i);

    for (uint32_t i = 0; i < n; ++i) {
        uint32_t rot = sa[i];
        if (rot == 0) primary_index = i;
        uint8_t sym = in[rot == 0 ? (n - 1) : (rot - 1)];
        uint8_t rank = 0;
        while (mtf[rank] != sym) ++rank;
        out[i] = rank;
        if (rank > 0) {
            std::memmove(&mtf[1], &mtf[0], rank);
            mtf[0] = sym;
        }
    }
    return primary_index;
}

void reserv_bwt_mtf_inverse(const uint8_t* in, size_t len, uint32_t primary_index, uint8_t* out) {
    if (len == 0) return;
    std::vector<uint8_t> L(len);
    uint8_t mtf[256];
    for (int i = 0; i < 256; ++i) mtf[i] = static_cast<uint8_t>(i);

    uint32_t counts[256] = {0};
    for (size_t i = 0; i < len; ++i) {
        uint8_t rank = in[i];
        uint8_t sym = mtf[rank];
        if (rank > 0) {
            std::memmove(&mtf[1], &mtf[0], rank);
            mtf[0] = sym;
        }
        L[i] = sym;
        counts[sym]++;
    }

    uint32_t cumul[256] = {0};
    uint32_t sum = 0;
    for (int c = 0; c < 256; ++c) {
        cumul[c] = sum;
        sum += counts[c];
    }

    std::vector<uint32_t> T(len);
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = L[i];
        T[i] = cumul[c]++;
    }

    uint32_t p = primary_index < len ? primary_index : 0;
    for (size_t i = len; i > 0; --i) {
        out[i - 1] = L[p];
        p = T[p];
    }
}

} // extern "C"
