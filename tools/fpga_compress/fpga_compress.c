//-----------------------------------------------------------------------------
// piwi, 2017, 2018
//
// This code is licensed to you under the terms of the GNU GPL, version 2 or,
// at your option, any later version. See the LICENSE.txt file for the text of
// the license.
//-----------------------------------------------------------------------------
// Compression tool for FPGA config files. Compress several *.bit files at
// compile time. Decompression is done at run time (see fpgaloader.c).
// This uses the lz4 library tuned to this specific case. The small file sizes
// allow to use "insane" parameters for optimum compression ratio.
//-----------------------------------------------------------------------------

#include <stdio.h>
#include <stdlib.h>
#include <libgen.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <inttypes.h>
#include <sys/stat.h>
#include "time.h"
#include "fpga.h"
#include "lz4hc.h"
#include "logtext_compress.h"

int fileno(FILE *);

#ifndef MIN
#define MIN(a,b) ((a) < (b) ? (a) : (b))
#endif

static void usage(void) {
    fprintf(stdout, "Usage: fpga_compress <infile1> <infile2> ... <infile_n> <outfile>\n");
    fprintf(stdout, "          Combine n FPGA bitstream files and compress them into one.\n\n");
    fprintf(stdout, "       fpga_compress -s <infile> <outfile>\n");
    fprintf(stdout, "          Compress <infile> into ONE single LZ4 block. Used for the ARM .data section\n\n");
    fprintf(stdout, "       fpga_compress -v <infile1> <infile2> ... <infile_n> <outfile>\n");
    fprintf(stdout, "          Extract Version Information from FPGA bitstream files and write it to <outfile>\n\n");
    fprintf(stdout, "       fpga_compress -d <infile> <outfile(s)>\n");
    fprintf(stdout, "          Decompress <infile>. Write one output file per bitstream it holds\n\n");
    fprintf(stdout, "       fpga_compress -l <infile> <outfile>\n");
    fprintf(stdout, "          Compress the ARM .logtext section (firmware log strings) for the .logblob section\n\n");
}

static int logtext_file(const char *infile_name, const char *outfile_name) {
    FILE *infile = fopen(infile_name, "rb");
    if (infile == NULL) {
        fprintf(stderr, "Error. Cannot open input file %s\n\n", infile_name);
        return (EXIT_FAILURE);
    }
    fseek(infile, 0, SEEK_END);
    long insize = ftell(infile);
    fseek(infile, 0, SEEK_SET);
    uint8_t *text = (insize > 0) ? malloc(insize) : NULL;
    if (text == NULL || fread(text, 1, insize, infile) != (size_t)insize) {
        fprintf(stderr, "Error. Cannot read input file %s\n\n", infile_name);
        free(text);
        fclose(infile);
        return (EXIT_FAILURE);
    }
    fclose(infile);

    uint8_t *blob = NULL;
    size_t blobsize = logtext_compress(text, insize, &blob);
    free(text);
    if (blobsize == 0) {
        return (EXIT_FAILURE);
    }

    FILE *outfile = fopen(outfile_name, "wb");
    if (outfile == NULL || fwrite(blob, 1, blobsize, outfile) != blobsize) {
        fprintf(stderr, "Error. Cannot write output file %s\n\n", outfile_name);
        free(blob);
        if (outfile) {
            fclose(outfile);
        }
        return (EXIT_FAILURE);
    }
    free(blob);
    fclose(outfile);
    return (EXIT_SUCCESS);
}

// Read a whole file, at most max_size bytes. Returns a malloc'ed buffer or NULL
static uint8_t *read_whole_file(FILE *infile, uint32_t max_size, uint32_t *size) {
    if (fseek(infile, 0L, SEEK_END) != 0) {
        return NULL;
    }
    long len = ftell(infile);
    fseek(infile, 0L, SEEK_SET);
    if (len <= 0 || (unsigned long)len > max_size) {
        return NULL;
    }

    uint8_t *buf = calloc(len, sizeof(uint8_t));
    if (buf == NULL) {
        return NULL;
    }

    if (fread(buf, sizeof(uint8_t), len, infile) != (size_t)len) {
        free(buf);
        return NULL;
    }
    *size = (uint32_t)len;
    return buf;
}

// Compress data as one LZ4 stream of [int length][block] records, each block at most
// block_size bytes before compression. Returns the bytes written, or -1
static long lz4_compress_stream(const uint8_t *data, uint32_t size, uint32_t block_size, FILE *outfile) {

    uint32_t outsize_max = LZ4_compressBound(block_size);
    char *outbuf = calloc(outsize_max, sizeof(char));
    char *ring_buffer = calloc(block_size, sizeof(char));
    LZ4_streamHC_t *lz4_streamhc = LZ4_createStreamHC();
    if (outbuf == NULL || ring_buffer == NULL || lz4_streamhc == NULL) {
        fprintf(stderr, "Failed to allocate memory\n");
        free(ring_buffer);
        free(outbuf);
        LZ4_freeStreamHC(lz4_streamhc);
        return -1;
    }
    LZ4_resetStreamHC_fast(lz4_streamhc, LZ4HC_CLEVEL_MAX);

    long written = 0;
    uint32_t current_in = 0;
    while (current_in < size) {

        int bytes_to_copy = MIN(block_size, (size - current_in));
        memcpy(ring_buffer, data + current_in, bytes_to_copy);

        int cmp_bytes = LZ4_compress_HC_continue(lz4_streamhc, ring_buffer, outbuf, bytes_to_copy, outsize_max);
        if (cmp_bytes <= 0) {
            fprintf(stderr, "(lz4 - zlib_compress) error,  got negative number of bytes from LZ4_compress_HC_continue call. got %d", cmp_bytes);
            written = -1;
            break;
        }

        // write size
        fwrite(&cmp_bytes, sizeof(int), 1, outfile);

        // write compressed data
        fwrite(outbuf, sizeof(char), cmp_bytes, outfile);

        current_in += bytes_to_copy;
        written += sizeof(int) + cmp_bytes;
    }

    free(ring_buffer);
    free(outbuf);
    LZ4_freeStreamHC(lz4_streamhc);
    return written;
}

// "-s": the firmware's .data section. start.c's uncompress_data_section() reads ONE
// 4-byte length and does ONE LZ4_decompress_safe(), so this must come out as a
// SINGLE block - it has no loop over blocks, and a short result is not treated as an
// error, so a second block would silently leave the tail of .data uninitialized.
// That is why it gets its own, much larger, block size, never FPGA_RING_BUFFER_BYTES.
static int compress_single_block(FILE *infile, FILE *outfile) {
    const uint32_t block_size = 1024 * 1024;

    uint32_t size = 0;
    uint8_t *data = read_whole_file(infile, FPGA_CONFIG_SIZE, &size);
    if (data == NULL) {
        fprintf(stderr, "Input file empty, unreadable or too big (> %li bytes)\n", FPGA_CONFIG_SIZE);
        return (EXIT_FAILURE);
    }

    long written = lz4_compress_stream(data, size, block_size, outfile);
    free(data);
    if (written <= 0) {
        fprintf(stderr, "error in lz4");
        return (EXIT_FAILURE);
    }
    fprintf(stdout, "compressed %u input bytes to %ld output bytes\n", size, written - (long)sizeof(int));
    return (EXIT_SUCCESS);
}

// fpga_all.bit.z: uint32 count, uint32 offset[count] from the start of the file, then one
// independent LZ4 stream per bitstream, in input order (the order of the -v table).
// The ARM decompresses only the stream it loads, one FPGA_RING_BUFFER_BYTES block at a
// time (see get_from_fpga_stream()), so the block size must match.
static int compress_fpga_bitstreams(FILE *infile[], uint8_t num_infiles, FILE *outfile) {

    uint32_t *index = calloc(1 + num_infiles, sizeof(uint32_t));
    if (index == NULL) {
        fprintf(stderr, "Failed to allocate memory\n");
        return (EXIT_FAILURE);
    }
    index[0] = num_infiles;

    // placeholder, rewritten once the offsets are known
    fwrite(index, sizeof(uint32_t), 1 + num_infiles, outfile);
    long pos = (1 + num_infiles) * sizeof(uint32_t);

    uint32_t total_in = 0;
    for (uint16_t i = 0; i < num_infiles; i++) {
        uint32_t size = 0;
        uint8_t *data = read_whole_file(infile[i], FPGA_CONFIG_SIZE, &size);
        if (data == NULL) {
            fprintf(stderr,
                    "Input file %u empty, unreadable or too big (> %li bytes). Probably not a PM3 FPGA config file.\n"
                    , i + 1
                    , FPGA_CONFIG_SIZE
                   );
            free(index);
            return (EXIT_FAILURE);
        }

        index[1 + i] = (uint32_t)pos;
        long written = lz4_compress_stream(data, size, FPGA_RING_BUFFER_BYTES, outfile);
        free(data);
        if (written <= 0) {
            free(index);
            return (EXIT_FAILURE);
        }
        pos += written;
        total_in += size;
    }

    fseek(outfile, 0L, SEEK_SET);
    fwrite(index, sizeof(uint32_t), 1 + num_infiles, outfile);
    free(index);

    fprintf(stdout, "compressed %u input bytes to %ld output bytes\n", total_in, pos);
    return (EXIT_SUCCESS);
}

// Unpack fpga_all.bit.z, one output file per bitstream
static int decompress_fpga_bitstreams(FILE *infile, FILE *outfiles[], uint8_t num_outfiles) {

    uint32_t size = 0;
    uint8_t *inbuf = read_whole_file(infile, 16 * 1024 * 1024, &size);
    if (inbuf == NULL) {
        fprintf(stderr, "error, cannot read the input file\n");
        return (EXIT_FAILURE);
    }

    uint32_t count = 0;
    if (size >= sizeof(uint32_t)) {
        memcpy(&count, inbuf, sizeof(uint32_t));
    }
    if (count == 0 || (uint64_t)(1 + count) * sizeof(uint32_t) > size) {
        fprintf(stderr, "error, not a compressed FPGA bitstream file\n");
        free(inbuf);
        return (EXIT_FAILURE);
    }
    if (count != num_outfiles) {
        fprintf(stderr, "error, the file holds %u bitstreams, %u output files given\n", count, num_outfiles);
        free(inbuf);
        return (EXIT_FAILURE);
    }

    long total_size = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint32_t start, end = size;
        memcpy(&start, inbuf + (1 + i) * sizeof(uint32_t), sizeof(uint32_t));
        if (i + 1 < count) {
            memcpy(&end, inbuf + (2 + i) * sizeof(uint32_t), sizeof(uint32_t));
        }
        if (start < (1 + count) * sizeof(uint32_t) || start > end || end > size) {
            fprintf(stderr, "error, bad offset for bitstream %u\n", i + 1);
            free(inbuf);
            return (EXIT_FAILURE);
        }

        LZ4_streamDecode_t lz4StreamDecode_body = {{ 0 }};
        char outbuf[FPGA_RING_BUFFER_BYTES] = {0};
        uint32_t p = start;
        while (p < end) {
            int cmp_bytes = 0;
            if (end - p < sizeof(int)) {
                break;
            }
            memcpy(&cmp_bytes, inbuf + p, sizeof(int));
            p += sizeof(int);
            if (cmp_bytes <= 0 || (uint32_t)cmp_bytes > end - p) {
                break;
            }

            int dec_bytes = LZ4_decompress_safe_continue(&lz4StreamDecode_body, (char *)inbuf + p, outbuf, cmp_bytes, FPGA_RING_BUFFER_BYTES);
            if (dec_bytes <= 0) {
                break;
            }
            fwrite(outbuf, sizeof(char), dec_bytes, outfiles[i]);
            total_size += dec_bytes;
            p += cmp_bytes;
        }

        if (p != end) {
            fprintf(stderr, "error, bitstream %u is damaged\n", i + 1);
            free(inbuf);
            return (EXIT_FAILURE);
        }
    }

    printf("uncompressed %u input bytes to %li output bytes\n", size, total_size);
    free(inbuf);
    return (EXIT_SUCCESS);
}

/* Simple Xilinx .bit parser. The file starts with the fixed opaque byte sequence
 * 00 09 0f f0 0f f0 0f f0 0f f0 00 00 01
 * After that the format is 1 byte section type (ASCII character), 2 byte length
 * (big endian), <length> bytes content. Except for section 'e' which has 4 bytes
 * length.
 */
static int bitparse_find_section(FILE *infile, char section_name, unsigned int *section_length) {

#define MAX_FPGA_BIT_STREAM_HEADER_SEARCH 100  // maximum number of bytes to search for the requested section

    int result = 0;
    uint16_t numbytes = 0;
    while (numbytes < MAX_FPGA_BIT_STREAM_HEADER_SEARCH) {
        char current_name = (char)fgetc(infile);
        numbytes++;
        if (current_name < 'a' || current_name > 'e') {
            /* Strange section name, abort */
            break;
        }
        uint32_t current_length = 0;
        int tmp;
        switch (current_name) {
            case 'e':
                /* Four byte length field */
                for (int i = 0; i < 4; i++) {
                    tmp = fgetc(infile);
                    /* image length sanity check, should be under 300KB */
                    if ((tmp < 0) || (tmp > 300 * 1024)) {
                        break;
                    }
                    current_length += tmp << (24 - (i * 8));
                }
                numbytes += 4;
                break;
            default: /* Fall through, two byte length field */
                for (int i = 0; i < 2; i++) {
                    tmp = fgetc(infile);
                    /* if name, date or time fields are too long, we probably shouldn't parse them */
                    if ((tmp < 0) || (tmp > 64)) {
                        break;
                    }
                    current_length += tmp << (8 - (i * 8));
                }
                numbytes += 2;
                break;
        }

        if (current_name != 'e' && current_length > 255) {
            /* Maybe a parse error */
            break;
        }

        if (current_name == section_name) {
            /* Found it */
            *section_length = current_length;
            result = 1;
            break;
        }

        for (uint32_t i = 0; i < current_length && numbytes < MAX_FPGA_BIT_STREAM_HEADER_SEARCH; i++) {
            (void)fgetc(infile);
            numbytes++;
        }
    }
    return result;
}

static int FpgaGatherVersion(FILE *infile, char *infile_name, char *dst, int len) {
    uint32_t fpga_info_len;
    char tempstr[40] = {0x00};

    dst[0] = '\0';

    for (uint16_t i = 0; i < FPGA_BITSTREAM_FIXED_HEADER_SIZE; i++) {
        if (fgetc(infile) != bitparse_fixed_header[i]) {
            fprintf(stderr, "Invalid FPGA file. Aborting...\n\n");
            fprintf(stderr, "File: %s\n", infile_name);

            return (EXIT_FAILURE);
        }
    }

    if (bitparse_find_section(infile, 'a', &fpga_info_len)) {
        for (uint32_t i = 0; i < fpga_info_len; i++) {
            char c = (char)fgetc(infile);
            if (i < sizeof(tempstr)) {
                tempstr[i] = c;
            }
        }

        strncat(dst, tempstr, len - strlen(dst) - 1);
    }

    strncat(dst, " image ", len - strlen(dst) - 1);
    if (bitparse_find_section(infile, 'b', &fpga_info_len)) {
        for (uint32_t i = 0; i < fpga_info_len; i++) {
            char c = (char)fgetc(infile);
            if (i < sizeof(tempstr)) {
                tempstr[i] = c;
            }
        }
        strncat(dst, tempstr, len - strlen(dst) - 1);
    }

    // Get file statistics to extract date and time via file timestamp
    int fd = fileno(infile);
    struct stat fileStat;

    if (fstat(fd, &fileStat) == 0) {
        struct tm *modTime = localtime(&fileStat.st_mtime);


        char timeBuf[64];
        snprintf(timeBuf, sizeof(timeBuf), " %02d-%02d-%04d %02d:%02d:%02d",
                 modTime->tm_mday, modTime->tm_mon + 1, modTime->tm_year + 1900,
                 modTime->tm_hour, modTime->tm_min, modTime->tm_sec);

        strncat(dst, timeBuf, len - strlen(dst) - 1);
    }

    return 0;
}

static void print_version_info_preamble(FILE *outfile, int num_infiles) {
    fprintf(outfile, "//-----------------------------------------------------------------------------\n");
    fprintf(outfile, "// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.\n");
    fprintf(outfile, "//\n");
    fprintf(outfile, "// This code is licensed to you under the terms of the GNU GPL, version 3 or,\n");
    fprintf(outfile, "// at your option, any later version. See the LICENSE.txt file for the text of\n");
    fprintf(outfile, "// the license.\n");
    fprintf(outfile, "//-----------------------------------------------------------------------------\n");
    fprintf(outfile, "// Version information on fpga images\n");
    fprintf(outfile, "//\n");
    fprintf(outfile, "// This file is generated by fpga_compress. Don't edit!\n");
    fprintf(outfile, "//-----------------------------------------------------------------------------\n");
    fprintf(outfile, "\n\n");
    fprintf(outfile, "#include \"fpga.h\"\n\n");
    fprintf(outfile, "const int g_fpga_bitstream_num = %d;\n", num_infiles);
    fprintf(outfile, "const FPGA_VERSION_INFORMATION g_fpga_version_information[%d] = {\n", num_infiles);
}

static int generate_fpga_version_info(FILE *infile[], char *infile_names[], int num_infiles, FILE *outfile) {

    char version_string[80] = "";

    print_version_info_preamble(outfile, num_infiles);

    for (int i = 0; i < num_infiles; i++) {
        FpgaGatherVersion(infile[i], infile_names[i], version_string, sizeof(version_string));
        fprintf(outfile, "    { \"%s\"", version_string);

        // PM3-ULT images carry the same roles under their own design names
        if (!memcmp("fpga_pm3_lf.ncd", version_string, sizeof("fpga_pm3_lf.ncd") - 1) ||
                !memcmp("fpga_pm3_ult_lf.ncd", version_string, sizeof("fpga_pm3_ult_lf.ncd") - 1))
            fprintf(outfile, ", FPGA_BITSTREAM_LF }");
        else if (!memcmp("fpga_pm3_hf_15.ncd", version_string, sizeof("fpga_pm3_hf_15.ncd") - 1) ||
                 !memcmp("fpga_pm3_ult_hf_15.ncd", version_string, sizeof("fpga_pm3_ult_hf_15.ncd") - 1))
            fprintf(outfile, ", FPGA_BITSTREAM_HF_15 }");
        else if (!memcmp("fpga_pm3_hf.ncd", version_string, sizeof("fpga_pm3_hf.ncd") - 1) ||
                 !memcmp("fpga_pm3_ult_hf.ncd", version_string, sizeof("fpga_pm3_ult_hf.ncd") - 1))
            fprintf(outfile, ", FPGA_BITSTREAM_HF }");
        else if (!memcmp("fpga_pm3_felica.ncd", version_string, sizeof("fpga_pm3_felica.ncd") - 1) ||
                 !memcmp("fpga_pm3_ult_felica.ncd", version_string, sizeof("fpga_pm3_ult_felica.ncd") - 1))
            fprintf(outfile, ", FPGA_BITSTREAM_HF_FELICA }");
        else
            fprintf(outfile, ", FPGA_BITSTREAM_UNKNOWN }");

        if (i != num_infiles - 1) {
            fprintf(outfile, ",");
        }
        fprintf(outfile, "\n");
    }
    fprintf(outfile, "};\n");
    return EXIT_SUCCESS;
}

int main(int argc, char **argv) {
    if (argc == 1 || argc == 2) {
        usage();
        return (EXIT_FAILURE);
    }

    if (!strcmp(argv[1], "-l")) { // compress firmware log text
        if (argc != 4) {
            usage();
            return (EXIT_FAILURE);
        }
        return logtext_file(argv[2], argv[3]);
    }

    if (!strcmp(argv[1], "-d")) { // Decompress

        if (argc < 4) {
            usage();
            return (EXIT_FAILURE);
        }

        uint8_t num_output_files = argc - 3;
        FILE **outfiles = calloc(num_output_files, sizeof(FILE *));
        char **outfile_names = calloc(num_output_files, sizeof(char *));
        if (outfiles == NULL || outfile_names == NULL) {
            fprintf(stderr, "Failed to allocate memory\n\n");
            free(outfiles);
            free(outfile_names);
            return (EXIT_FAILURE);
        }
        for (uint8_t i = 0; i < num_output_files; i++) {
            outfile_names[i] = argv[i + 3];
            outfiles[i] = fopen(outfile_names[i], "wb");
            if (outfiles[i] == NULL) {
                fprintf(stderr, "Error. Cannot open output file %s\n\n", outfile_names[i]);
                free(outfile_names);
                free(outfiles);
                return (EXIT_FAILURE);
            }
        }

        FILE *infile = fopen(argv[2], "rb");
        if (infile == NULL) {
            fprintf(stderr, "Error. Cannot open input file %s\n\n", argv[2]);

            // close file handlers
            for (uint16_t j = 0; j < num_output_files; j++) {
                fclose(outfiles[j]);
            }

            free(outfile_names);
            free(outfiles);
            return (EXIT_FAILURE);
        }

        int ret = decompress_fpga_bitstreams(infile, outfiles, num_output_files);

        // close file handlers
        fclose(infile);
        for (uint16_t j = 0; j < num_output_files; j++) {
            fclose(outfiles[j]);
        }

        free(outfile_names);
        free(outfiles);
        return (ret);

    } else { // Compress or generate version info

        bool generate_version_file = false;
        bool single_block = false;
        uint8_t num_input_files = 0;
        uint8_t first_input_file = 1;

        if (!strcmp(argv[1], "-v")) {  // generate version info
            generate_version_file = true;
            first_input_file = 2;
            num_input_files = argc - 3;
        } else if (!strcmp(argv[1], "-s")) {  // compress one file into a single block
            single_block = true;
            first_input_file = 2;
            num_input_files = argc - 3;
        } else {  // compress 1..n fpga files
            num_input_files = argc - 2;
        }

        if (num_input_files == 0) {
            usage();
            return (EXIT_FAILURE);
        }

        if (single_block && num_input_files != 1) {
            fprintf(stderr, "Error. -s takes exactly one input file\n\n");
            return (EXIT_FAILURE);
        }

        FILE **infiles = calloc(num_input_files, sizeof(FILE *));
        char **infile_names = calloc(num_input_files, sizeof(char *));
        if (infiles == NULL || infile_names == NULL) {
            fprintf(stderr, "Failed to allocate memory\n\n");
            free(infile_names);
            free(infiles);
            return (EXIT_FAILURE);
        }
        for (uint8_t i = 0; i < num_input_files; i++) {
            infile_names[i] = argv[i + first_input_file];
            infiles[i] = fopen(infile_names[i], "rb");
            if (infiles[i] == NULL) {
                fprintf(stderr, "Error. Cannot open input file %s\n\n", infile_names[i]);
                free(infile_names);
                free(infiles);
                return (EXIT_FAILURE);
            }
        }

        FILE *outfile = fopen(argv[argc - 1], "wb");
        if (outfile == NULL) {
            fprintf(stderr, "Error. Cannot open output file %s\n\n", argv[argc - 1]);

            // close file handlers
            for (uint16_t j = 0; j < num_input_files; j++) {
                fclose(infiles[j]);
            }

            free(infile_names);
            free(infiles);
            return (EXIT_FAILURE);
        }

        int ret = 0;
        if (generate_version_file) {
            ret = generate_fpga_version_info(infiles, infile_names, num_input_files, outfile);
        } else if (single_block) {
            ret = compress_single_block(infiles[0], outfile);
        } else {
            ret = compress_fpga_bitstreams(infiles, num_input_files, outfile);
        }

        // close file handlers
        fclose(outfile);
        for (uint16_t j = 0; j < num_input_files; j++) {
            fclose(infiles[j]);
        }

        // free file name allocs
        free(infile_names);
        free(infiles);
        return (ret);
    }
}
