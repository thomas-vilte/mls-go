// Package ciphersuite - Cipher Suite 2 (MLS_128_DHKEMP256_AES128GCM_SHA256_P256)
package ciphersuite

// DeriveKeyPairP256 derives a P-256 key pair deterministically from IKM with DeriveKeyPair of
// DHKEM(P-256, HKDF-SHA256) (RFC 9180 §7.1.3): LabeledExtract("", "dkp_prk", ikm) and the "candidate" loop of
// LabeledExpand, with suite_id "KEM" || I2OSP(0x0010, 2). It is DeriveKeyPair(MLS128DHKEMP256, ikm) in encoded
// form. Earlier versions used a plain HKDF with the info "DKEM P256" and did not match RFC 9180.
func DeriveKeyPairP256(ikm []byte) (pubKey, privKey []byte, err error) {
	priv, err := DeriveKeyPair(MLS128DHKEMP256, ikm)
	if err != nil {
		return nil, nil, err
	}
	return priv.PublicKey().Bytes(), priv.Bytes(), nil
}
