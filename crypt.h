#ifndef CRYPT_H
#define CRYPT_H

#include <stdint.h>
#include <stdlib.h>
#include "key.h"

#define BLOCK_SIZE 960
#define IV_SIZE 16
#define SEQ_SIZE 8
#define TAG_SIZE 32
#define PACKET_SIZE (IV_SIZE + SEQ_SIZE + BLOCK_SIZE + TAG_SIZE)

static int crypt_aes(int, const unsigned char *, const unsigned char *,
                     const unsigned char *, unsigned char *);
static int make_mac(const unsigned char *, const unsigned char *,
                    unsigned char *);

static uint64_t transmit_sequence, receive_sequence;
static int received_sequence;

static int seal(const unsigned char *key, const unsigned char *plain,
                unsigned char *packet)
{
    uint64_t sequence = transmit_sequence++;

    arc4random_buf(packet, IV_SIZE);
    for (int i = SEQ_SIZE - 1; i >= 0; --i) {
        packet[IV_SIZE + i] = (unsigned char)sequence;
        sequence >>= 8;
    }

    return crypt_aes(1, key, packet, plain,
                     packet + IV_SIZE + SEQ_SIZE) ||
           make_mac(key + 32, packet,
                    packet + IV_SIZE + SEQ_SIZE + BLOCK_SIZE);
}

static int unseal(const unsigned char *key, const unsigned char *packet,
                  int size, unsigned char *plain)
{
    unsigned char tag[TAG_SIZE], difference = 0;
    uint64_t sequence = 0;

    if (size != PACKET_SIZE || make_mac(key + 32, packet, tag)) return -1;

    for (int i = 0; i < TAG_SIZE; ++i)
        difference |= tag[i] ^ packet[IV_SIZE + SEQ_SIZE + BLOCK_SIZE + i];
    if (difference) return -1;

    for (int i = 0; i < SEQ_SIZE; ++i)
        sequence = (sequence << 8) | packet[IV_SIZE + i];
    if (received_sequence && sequence <= receive_sequence) return -1;

    if (crypt_aes(0, key, packet,
                  packet + IV_SIZE + SEQ_SIZE, plain)) return -1;

    receive_sequence = sequence;
    received_sequence = 1;
    return 0;
}

#endif
