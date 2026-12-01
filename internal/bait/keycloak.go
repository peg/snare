package bait

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// KeycloakLifetime is how long the planted access token stays valid. JWT
// scanners make no request for an expired token.
const KeycloakLifetime = 365 * 24 * time.Hour

// KeycloakKey derives the canary's Ed25519 signing key from its token ID, so
// a receiver can publish the matching JWKS from the request alone.
func KeycloakKey(tokenID string) (priv ed25519.PrivateKey, x, kid string) {
	priv = ed25519.NewKeyFromSeed(derive(tokenID, "signing-key"))
	x = b64(priv.Public().(ed25519.PublicKey))
	thumb := sha256.Sum256([]byte(`{"crv":"Ed25519","kty":"OKP","x":"` + x + `"}`))
	return priv, x, b64(thumb[:])
}

// KeycloakConfig renders a Keycloak admin CLI config (kcadm.config) holding
// an EdDSA access token whose issuer is serverURL/realms/master. JWT secret
// scanners fetch that issuer's OIDC discovery document and JWKS to verify
// it, which fires the canary. Output depends only on its arguments, so
// restore and rotate reproduce it.
func KeycloakConfig(serverURL, tokenID string, plantedAt time.Time) string {
	priv, _, kid := KeycloakKey(tokenID)
	iss := serverURL + "/realms/master"
	iat := plantedAt.Unix()
	exp := plantedAt.Add(KeycloakLifetime).Unix()
	refreshExp := plantedAt.Add(30 * time.Minute).Unix()
	users := []string{"admin", "kc-admin", "platform-admin", "iam-admin"}
	user := users[int(derive(tokenID, "user")[0])%len(users)]
	sid := uuidFrom(derive(tokenID, "sid"))

	access := signJWT(fmt.Sprintf(`{"alg":"EdDSA","typ" : "JWT","kid" : %q}`, kid),
		fmt.Sprintf(`{"exp":%d,"iat":%d,"jti":%q,"iss":%q,"sub":%q,"typ":"Bearer","azp":"admin-cli","sid":%q,"acr":"1","scope":"profile email","email_verified":false,"preferred_username":%q}`,
			exp, iat, uuidFrom(derive(tokenID, "jti")), iss, uuidFrom(derive(tokenID, "sub")), sid, user),
		func(in []byte) []byte { return ed25519.Sign(priv, in) })
	// Keycloak signs refresh tokens with a realm HMAC key; scanners skip HS*.
	// Headers keep Keycloak's spacing, which its tokens are recognized by.
	refreshKey := derive(tokenID, "refresh-key")
	refresh := signJWT(fmt.Sprintf(`{"alg":"HS512","typ" : "JWT","kid" : %q}`, uuidFrom(derive(tokenID, "refresh-kid"))),
		fmt.Sprintf(`{"exp":%d,"iat":%d,"jti":%q,"iss":%q,"aud":%q,"sub":%q,"typ":"Refresh","azp":"admin-cli","sid":%q,"scope":"profile email"}`,
			refreshExp, iat, uuidFrom(derive(tokenID, "refresh-jti")), iss, iss, uuidFrom(derive(tokenID, "sub")), sid),
		func(in []byte) []byte { m := hmac.New(sha512.New, refreshKey); m.Write(in); return m.Sum(nil) })

	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	return fmt.Sprintf(`{
  "serverUrl" : %[1]s,
  "realm" : "master",
  "truststore" : null,
  "endpoints" : {
    %[1]s : {
      "master" : {
        "serverUrl" : %[1]s,
        "realm" : "master",
        "clientId" : "admin-cli",
        "token" : %[2]s,
        "refreshToken" : %[3]s,
        "expiresAt" : %[4]d,
        "refreshExpiresAt" : %[5]d
      }
    }
  }
}
`, q(serverURL), q(access), q(refresh), exp*1000, refreshExp*1000)
}

func signJWT(header, claims string, sign func([]byte) []byte) string {
	in := b64([]byte(header)) + "." + b64([]byte(claims))
	return in + "." + b64(sign([]byte(in)))
}

func derive(tokenID, purpose string) []byte {
	sum := sha256.Sum256([]byte("snare-keycloak-v1\x00" + purpose + "\x00" + tokenID))
	return sum[:]
}

func uuidFrom(b []byte) string {
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:16])
	return strings.Join([]string{h[:8], h[8:12], h[12:16], h[16:20], h[20:32]}, "-")
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
