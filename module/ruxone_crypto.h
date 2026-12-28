/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Kernel crypto for the GIP authentication of ruxone (the Rust side has no
 * kernel crypto API): random bytes, a SHA-256 transcript, SHA-256,
 * HMAC-SHA256 and ECDH on P-256. The protocol (what is hashed, the PRF,
 * message layouts) stays in Rust (auth.rs); the Rust side mirrors these
 * declarations in an `extern "C"` block (ruxone_main.rs).
 */
#ifndef RUXONE_CRYPTO_H
#define RUXONE_CRYPTO_H

#include <linux/types.h>

struct ruxone_crypto;

/* Sizes of the P-256 keys and of SHA-256 digests. */
#define RUXONE_CRYPTO_PUBKEY_LEN 64
#define RUXONE_CRYPTO_PRIVATE_LEN 32
#define RUXONE_CRYPTO_DIGEST_LEN 32

struct ruxone_crypto *ruxone_crypto_new(void);
void ruxone_crypto_free(struct ruxone_crypto *c);
void ruxone_crypto_random(u8 *out, u32 len);
void ruxone_crypto_transcript_reset(struct ruxone_crypto *c);
void ruxone_crypto_transcript_update(struct ruxone_crypto *c, const u8 *data,
				     u32 len);
void ruxone_crypto_transcript_digest(struct ruxone_crypto *c, u8 *out);
void ruxone_crypto_sha256(const u8 *data, u32 len, u8 *out);
void ruxone_crypto_hmac_sha256(const u8 *key, u32 key_len, const u8 *a,
			       u32 a_len, const u8 *b, u32 b_len,
			       const u8 *d, u32 d_len, u8 *out);
int ruxone_crypto_ecdh(const u8 *private_key, const u8 *peer, u8 *public_key,
		       u8 *secret);

#endif /* RUXONE_CRYPTO_H */
