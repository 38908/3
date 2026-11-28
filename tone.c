#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include "crypt.h"

#define INPUT_RATE 44100
#define OUTPUT_RATE 48000
#define INPUT_CHANNELS 2
#define PREBUFFER_BLOCKS 20
#define PACKET_INTERVAL_NS 10000000L

static int socket_fd = -1;
static FILE *received_file;
static atomic_int sending_done = 0;
static atomic_int receive_failed = 0;

static int crypt_aes(int encrypt, const unsigned char *key,
                     const unsigned char *iv, const unsigned char *input,
                     unsigned char *output)
{
    CCCryptorRef context = NULL;
    unsigned char extra[16];
    size_t written = 0, final = 0;

    CCCryptorStatus status =
        CCCryptorCreateWithMode(encrypt ? kCCEncrypt : kCCDecrypt,
            kCCModeCTR, kCCAlgorithmAES, ccNoPadding, iv, key, 32,
            NULL, 0, 0, kCCModeOptionCTR_BE, &context);

    if (status != kCCSuccess) {
        if (context)
            CCCryptorRelease(context);
        return -1;
    }

    status = CCCryptorUpdate(context, input, BLOCK_SIZE, output,
                             BLOCK_SIZE, &written);
    if (status == kCCSuccess)
        status = CCCryptorFinal(context, extra, sizeof extra, &final);

    CCCryptorRelease(context);
    return status == kCCSuccess && written == BLOCK_SIZE && final == 0
           ? 0 : -1;
}

static int make_mac(const unsigned char *key, const unsigned char *packet,
                    unsigned char *tag)
{
    CCHmac(kCCHmacAlgSHA256, key, 32, packet,
           IV_SIZE + SEQ_SIZE + BLOCK_SIZE, tag);
    return 0;
}

static uint16_t read_le16(const unsigned char *data)
{
    return (uint16_t)data[0] | (uint16_t)data[1] << 8;
}

static uint32_t read_le32(const unsigned char *data)
{
    return (uint32_t)data[0] | (uint32_t)data[1] << 8 |
           (uint32_t)data[2] << 16 | (uint32_t)data[3] << 24;
}

static int find_pcm_data(const unsigned char *wav, size_t wav_size,
                         const unsigned char **pcm, size_t *pcm_size)
{
    int valid_format = 0;
    size_t offset = 12;

    if (wav_size < 12 || memcmp(wav, "RIFF", 4) ||
        memcmp(wav + 8, "WAVE", 4))
        return -1;

    while (wav_size - offset >= 8) {
        const unsigned char *chunk = wav + offset;
        size_t chunk_size = read_le32(chunk + 4);
        offset += 8;

        if (chunk_size > wav_size - offset)
            return -1;

        if (!memcmp(chunk, "fmt ", 4) && chunk_size >= 16) {
            valid_format =
                read_le16(wav + offset) == 1 &&
                read_le16(wav + offset + 2) == INPUT_CHANNELS &&
                read_le32(wav + offset + 4) == INPUT_RATE &&
                read_le16(wav + offset + 12) == 4 &&
                read_le16(wav + offset + 14) == 16;
        } else if (!memcmp(chunk, "data", 4)) {
            *pcm = wav + offset;
            *pcm_size = chunk_size;
        }

        offset += chunk_size;
        if (chunk_size & 1) {
            if (offset == wav_size)
                return -1;
            ++offset;
        }
    }

    return valid_format && *pcm && *pcm_size % 4 == 0 ? 0 : -1;
}

static int32_t mono_sample(const unsigned char *pcm, uint64_t frame)
{
    const unsigned char *sample = pcm + frame * 4;
    int32_t left = read_le16(sample);
    int32_t right = read_le16(sample + 2);

    if (left >= 32768) left -= 65536;
    if (right >= 32768) right -= 65536;
    return (left + right) / 2;
}

static int16_t resample(const unsigned char *pcm, uint64_t input_frames,
                        uint64_t output_frame)
{
    uint64_t position = output_frame * INPUT_RATE;
    uint64_t frame = position / OUTPUT_RATE;
    uint32_t fraction = position % OUTPUT_RATE;
    uint64_t next_frame = frame + 1 < input_frames ? frame + 1 : frame;
    int32_t first = mono_sample(pcm, frame);
    int32_t second = mono_sample(pcm, next_frame);

    return (int16_t)(first +
        (int64_t)(second - first) * fraction / OUTPUT_RATE);
}

static void advance_deadline(struct timespec *deadline)
{
    deadline->tv_nsec += PACKET_INTERVAL_NS;
    if (deadline->tv_nsec >= 1000000000L) {
        ++deadline->tv_sec;
        deadline->tv_nsec -= 1000000000L;
    }
}

static int wait_until(const struct timespec *deadline)
{
    for (;;) {
        struct timespec now, remaining;

        if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
            return -1;

        remaining.tv_sec = deadline->tv_sec - now.tv_sec;
        remaining.tv_nsec = deadline->tv_nsec - now.tv_nsec;
        if (remaining.tv_nsec < 0) {
            --remaining.tv_sec;
            remaining.tv_nsec += 1000000000L;
        }

        if (remaining.tv_sec < 0 ||
            (remaining.tv_sec == 0 && remaining.tv_nsec == 0))
            return 0;

        if (nanosleep(&remaining, NULL) == 0)
            return 0;
        if (errno != EINTR)
            return -1;
    }
}

static void *receive_openbsd_audio(void *unused)
{
    (void)unused;
    struct pollfd pfd = { .fd = socket_fd, .events = POLLIN };
    unsigned char packet[PACKET_SIZE + 1], audio[BLOCK_SIZE];

    for (;;) {
        int ready = poll(&pfd, 1, 100);
        if (ready < 0) {
            if (errno == EINTR)
                continue;
            perror("poll");
            atomic_store(&receive_failed, 1);
            break;
        }

        if (ready == 0) {
            if (atomic_load(&sending_done))
                break;
            continue;
        }

        ssize_t size = recv(socket_fd, packet, sizeof packet, 0);
        if (size < 0) {
            if (errno == EINTR)
                continue;
            perror("recv");
            atomic_store(&receive_failed, 1);
            break;
        }

        if (size == PACKET_SIZE &&
            unseal(key, packet, (int)size, audio) == 0 &&
            fwrite(audio, 1, sizeof audio, received_file) != sizeof audio) {
            perror("write openbsd-audio.raw");
            atomic_store(&receive_failed, 1);
            break;
        }

        if (atomic_load(&sending_done))
            break;
    }

    return NULL;
}

int main(int argc, char **argv)
{
    struct sockaddr_in server = {
        .sin_family = AF_INET,
        .sin_port = htons(49321)
    };
    unsigned char *wav = NULL;
    const unsigned char *pcm = NULL;
    size_t pcm_size = 0;
    FILE *input = NULL;
    int result = 1;
    int receiver_started = 0;
    pthread_t receiver;
    struct timespec next_send;
    uint64_t input_frames, output_frames, output_frame = 0;
    unsigned long blocks_sent = 0;

    if (argc != 2 || inet_pton(AF_INET, argv[1], &server.sin_addr) != 1) {
        fprintf(stderr, "usage: %s SERVER_IP\n", argv[0]);
        return 2;
    }

    input = fopen("anthem.wav", "rb");
    if (!input) {
        perror("anthem.wav");
        goto done;
    }

    if (fseek(input, 0, SEEK_END) != 0) {
        perror("seek anthem.wav");
        goto done;
    }

    long file_size = ftell(input);
    if (file_size <= 0 || fseek(input, 0, SEEK_SET) != 0) {
        perror("read anthem.wav");
        goto done;
    }

    wav = malloc((size_t)file_size);
    if (!wav) {
        perror("malloc");
        goto done;
    }
    if (fread(wav, 1, (size_t)file_size, input) != (size_t)file_size) {
        fprintf(stderr, "read anthem.wav failed\n");
        goto done;
    }
    fclose(input);
    input = NULL;

    if (find_pcm_data(wav, (size_t)file_size, &pcm, &pcm_size) < 0) {
        fprintf(stderr, "unsupported WAV format\n");
        goto done;
    }

    input_frames = pcm_size / 4;
    output_frames = input_frames * OUTPUT_RATE / INPUT_RATE;
    if (input_frames == 0) {
        fprintf(stderr, "WAV contains no audio\n");
        goto done;
    }

    socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (socket_fd < 0 || connect(socket_fd, (struct sockaddr *)&server,
                                 sizeof server) < 0) {
        perror("socket/connect");
        goto done;
    }

    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) < 0) {
        perror("clock_gettime");
        goto done;
    }
    transmit_sequence =
        (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;

    received_file = fopen("openbsd-audio.raw", "wb");
    if (!received_file) {
        perror("openbsd-audio.raw");
        goto done;
    }

    int error = pthread_create(&receiver, NULL, receive_openbsd_audio, NULL);
    if (error) {
        fprintf(stderr, "pthread_create: %s\n", strerror(error));
        goto done;
    }
    receiver_started = 1;

    while (output_frame < output_frames) {
        unsigned char audio[BLOCK_SIZE] = {0};
        unsigned char packet[PACKET_SIZE];
        int samples = 0;

        while (samples < BLOCK_SIZE / 2 && output_frame < output_frames) {
            uint16_t sample = (uint16_t)resample(pcm, input_frames,
                                                  output_frame++);
            audio[2 * samples] = (unsigned char)sample;
            audio[2 * samples + 1] = (unsigned char)(sample >> 8);
            ++samples;
        }

        if (blocks_sent >= PREBUFFER_BLOCKS &&
            wait_until(&next_send) < 0) {
            perror("packet pacing");
            goto done;
        }

        if (seal(key + 64, audio, packet) != 0) {
            fprintf(stderr, "seal failed\n");
            goto done;
        }
        if (send(socket_fd, packet, sizeof packet, 0) !=
            (ssize_t)sizeof packet) {
            perror("send");
            goto done;
        }

        ++blocks_sent;
        if (blocks_sent == PREBUFFER_BLOCKS) {
            if (clock_gettime(CLOCK_MONOTONIC, &next_send) < 0) {
                perror("clock_gettime");
                goto done;
            }
            advance_deadline(&next_send);
        } else if (blocks_sent > PREBUFFER_BLOCKS) {
            advance_deadline(&next_send);
        }
    }

    result = 0;

done:
    if (receiver_started) {
        atomic_store(&sending_done, 1);
        pthread_join(receiver, NULL);
        if (atomic_load(&receive_failed))
            result = 1;
    }
    if (received_file)
        fclose(received_file);
    if (input)
        fclose(input);
    if (socket_fd >= 0)
        close(socket_fd);
    free(wav);
    return result;
}
