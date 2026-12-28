// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * Kernel crypto for the GIP authentication (see ruxone_crypto.h).
 *
 * The ECDH part follows xone's auth/crypto.c (gip_auth_ecdh_get_pubkey,
 * gip_auth_ecdh_get_secret, gip_auth_compute_ecdh): the "ecdh-nist-p256"
 * KPP transform, a new random private key per exchange, the shared X
 * coordinate hashed with SHA-256. Unlike xone, hashing uses the SHA-256
 * and HMAC-SHA256 library functions (no allocation, no failure); the
 * transcript is a struct sha256_ctx copied to read its digest, as xone
 * exports and re-imports the shash state. The private key can be fixed
 * for the known-answer self-test.
 */

#include <crypto/ecdh.h>
#include <crypto/kpp.h>
#include <crypto/sha2.h>
#include <linux/err.h>
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/string.h>

#include "ruxone_crypto.h"

struct ruxone_crypto {
	struct sha256_ctx transcript;
};

struct ruxone_crypto *ruxone_crypto_new(void)
{
	struct ruxone_crypto *c = kzalloc_obj(*c, GFP_KERNEL);

	if (c)
		sha256_init(&c->transcript);
	return c;
}

void ruxone_crypto_free(struct ruxone_crypto *c)
{
	kfree_sensitive(c);
}

void ruxone_crypto_random(u8 *out, u32 len)
{
	get_random_bytes(out, len);
}

void ruxone_crypto_transcript_reset(struct ruxone_crypto *c)
{
	sha256_init(&c->transcript);
}

void ruxone_crypto_transcript_update(struct ruxone_crypto *c, const u8 *data,
				     u32 len)
{
	sha256_update(&c->transcript, data, len);
}

void ruxone_crypto_transcript_digest(struct ruxone_crypto *c, u8 *out)
{
	struct sha256_ctx copy = c->transcript;

	/* sha256_final() wipes the copy. */
	sha256_final(&copy, out);
}

void ruxone_crypto_sha256(const u8 *data, u32 len, u8 *out)
{
	sha256(data, len, out);
}

void ruxone_crypto_hmac_sha256(const u8 *key, u32 key_len, const u8 *a,
			       u32 a_len, const u8 *b, u32 b_len,
			       const u8 *d, u32 d_len, u8 *out)
{
	struct hmac_sha256_ctx ctx;

	hmac_sha256_init_usingrawkey(&ctx, key, key_len);
	hmac_sha256_update(&ctx, a, a_len);
	hmac_sha256_update(&ctx, b, b_len);
	hmac_sha256_update(&ctx, d, d_len);
	/* Also wipes the context. */
	hmac_sha256_final(&ctx, out);
}

/* Buffers for the scatterlists (not on the stack). */
struct ruxone_ecdh_buf {
	u8 private_key[RUXONE_CRYPTO_PRIVATE_LEN];
	u8 public_key[RUXONE_CRYPTO_PUBKEY_LEN];
	u8 peer[RUXONE_CRYPTO_PUBKEY_LEN];
	u8 shared[RUXONE_CRYPTO_DIGEST_LEN];
};

static int ruxone_ecdh_run(struct crypto_kpp *tfm, struct ruxone_ecdh_buf *b,
			   bool fixed)
{
	struct ecdh key = {};
	struct kpp_request *req;
	struct scatterlist src, dest;
	DECLARE_CRYPTO_WAIT(wait);
	unsigned int packed_len;
	char *packed;
	int err;

	if (fixed) {
		key.key = (char *)b->private_key;
		key.key_size = sizeof(b->private_key);
	}
	/* key_size 0: the transform generates a random private key. */
	packed_len = crypto_ecdh_key_len(&key);
	packed = kzalloc(packed_len, GFP_KERNEL);
	if (!packed)
		return -ENOMEM;
	err = crypto_ecdh_encode_key(packed, packed_len, &key);
	if (!err)
		err = crypto_kpp_set_secret(tfm, packed, packed_len);
	kfree_sensitive(packed);
	if (err)
		return err;

	req = kpp_request_alloc(tfm, GFP_KERNEL);
	if (!req)
		return -ENOMEM;
	kpp_request_set_callback(req, CRYPTO_TFM_REQ_MAY_BACKLOG,
				 crypto_req_done, &wait);

	sg_init_one(&dest, b->public_key, sizeof(b->public_key));
	kpp_request_set_input(req, NULL, 0);
	kpp_request_set_output(req, &dest, sizeof(b->public_key));
	err = crypto_wait_req(crypto_kpp_generate_public_key(req), &wait);
	if (err)
		goto out;

	sg_init_one(&src, b->peer, sizeof(b->peer));
	sg_init_one(&dest, b->shared, sizeof(b->shared));
	kpp_request_set_input(req, &src, sizeof(b->peer));
	kpp_request_set_output(req, &dest, sizeof(b->shared));
	err = crypto_wait_req(crypto_kpp_compute_shared_secret(req), &wait);
out:
	kpp_request_free(req);
	return err;
}

/*
 * Our public key for @private_key (a new random key if NULL) and SHA-256
 * of the X coordinate shared with @peer. Keys are X || Y, big-endian.
 * Returns 0 or a negative errno (an invalid @peer point fails).
 */
int ruxone_crypto_ecdh(const u8 *private_key, const u8 *peer, u8 *public_key,
		       u8 *secret)
{
	struct ruxone_ecdh_buf *b;
	struct crypto_kpp *tfm;
	int err;

	b = kzalloc_obj(*b, GFP_KERNEL);
	if (!b)
		return -ENOMEM;
	if (private_key)
		memcpy(b->private_key, private_key, sizeof(b->private_key));
	memcpy(b->peer, peer, sizeof(b->peer));

	tfm = crypto_alloc_kpp("ecdh-nist-p256", 0, 0);
	if (IS_ERR(tfm)) {
		err = PTR_ERR(tfm);
		goto out;
	}
	err = ruxone_ecdh_run(tfm, b, private_key);
	crypto_free_kpp(tfm);
	if (!err) {
		memcpy(public_key, b->public_key, sizeof(b->public_key));
		sha256(b->shared, sizeof(b->shared), secret);
	}
out:
	kfree_sensitive(b);
	return err;
}
