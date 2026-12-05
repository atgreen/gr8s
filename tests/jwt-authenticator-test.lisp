;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Structured authentication (KEP-3331): the AuthenticationConfiguration is checked as
;;;; upstream checks it, and bearer JWTs from its issuers authenticate as kube-apiserver's
;;;; JWT authenticator lets them: signature, issuer, audience, time, claim rules, mappings.

(in-package #:gr8s/tests)
(def-suite jwt-authenticator :in gr8s)
(in-suite jwt-authenticator)

(defun jwt-test-segment (object)
  (gr8s.resources::base64url-encode (gr8s.resources::stringify-to-utf-8-bytes object)))

(defun jwt-test-rsa-sign (private-key message)
  "MESSAGE's RS256 signature under the ironclad RSA PRIVATE-KEY, as EMSA-PKCS1-v1_5 encodes it."
  (destructuring-bind (&key d n &allow-other-keys) (ironclad:destructure-private-key private-key)
    (let* ((length (ceiling (integer-length n) 8))
           (digest-info (concatenate '(vector (unsigned-byte 8))
                                     (cdr (assoc :sha256 gr8s.resources::+rsa-digest-info-prefixes+))
                                     (ironclad:digest-sequence :sha256 message)))
           (encoded (concatenate '(vector (unsigned-byte 8))
                                 #(0 1) (make-array (- length (length digest-info) 3) :initial-element #xff)
                                 #(0) digest-info)))
      (ironclad:integer-to-octets (ironclad:expt-mod (ironclad:octets-to-integer encoded) d n) :n-bits (* 8 length)))))

(defun jwt-test-token (header claims sign)
  (let* ((signed (concatenate 'string (jwt-test-segment header) "." (jwt-test-segment claims)))
         (signature (funcall sign (trivial-utf-8:string-to-utf-8-bytes signed))))
    (concatenate 'string signed "." (gr8s.resources::base64url-encode signature))))

(defun jwt-test-config (&rest jwt)
  (gr8s.resources::core-object "apiVersion" "apiserver.config.k8s.io/v1" "kind" "AuthenticationConfiguration"
                               "jwt" (coerce jwt 'vector)))

(defun jwt-test-issuer (url &rest fields)
  (let ((entry (gr8s.resources::core-object
                "issuer" (gr8s.resources::core-object "url" url "audiences" #("gr8s"))
                "claimMappings" (gr8s.resources::core-object
                                 "username" (gr8s.resources::core-object "claim" "email" "prefix" "oidc:")
                                 "groups" (gr8s.resources::core-object "claim" "groups" "prefix" "oidc:")
                                 "uid" (gr8s.resources::core-object "claim" "sub")))))
    (loop for (key value) on fields by #'cddr do (setf (gethash key entry) value))
    entry))

(test authentication-configuration-is-checked-as-upstream
  (flet ((refused (&rest jwt)
           (handler-case (progn (gr8s.resources::parse-authentication-configuration (apply #'jwt-test-config jwt)) nil)
             (error (condition) (princ-to-string condition)))))
    (is (= 1 (length (gr8s.resources::parse-authentication-configuration
                      (jwt-test-config (jwt-test-issuer "https://issuer.example"))))))
    (is (search "https" (refused (jwt-test-issuer "http://issuer.example"))))
    (is (search "Duplicate" (refused (jwt-test-issuer "https://a.example") (jwt-test-issuer "https://a.example"))))
    (let ((two (jwt-test-issuer "https://b.example")))
      (setf (gethash "audiences" (gethash "issuer" two)) #("one" "two"))
      (is (search "MatchAny" (refused two))))
    (let ((no-prefix (jwt-test-issuer "https://c.example")))
      (remhash "prefix" (gethash "username" (gethash "claimMappings" no-prefix)))
      (is (search "prefix" (refused no-prefix))))
    (flet ((with-username (url mapping &rest fields)
             (let ((issuer (apply #'jwt-test-issuer url fields)))
               (setf (gethash "username" (gethash "claimMappings" issuer)) mapping)
               issuer)))
      ;; Expressions compile; claim and expression are exclusive, and an expression takes no prefix.
      (is (null (refused (with-username "https://d.example" (gr8s.resources::core-object "expression" "claims.sub")))))
      (is (search "both be set" (refused (with-username "https://e.example" (gr8s.resources::core-object "claim" "sub" "prefix" "" "expression" "claims.sub")))))
      (is (search "prefix" (refused (with-username "https://f.example" (gr8s.resources::core-object "expression" "claims.sub" "prefix" "x:")))))
      (is (search "compilation failed" (refused (with-username "https://g.example" (gr8s.resources::core-object "expression" "claims.sub +")))))
      ;; Reading claims.email in an expression needs claims.email_verified checked too.
      (is (search "email_verified" (refused (with-username "https://h.example" (gr8s.resources::core-object "expression" "claims.email")))))
      (is (null (refused (with-username "https://i.example" (gr8s.resources::core-object "expression" "claims.email")
                                        "claimValidationRules" (vector (gr8s.resources::core-object "expression" "claims.email_verified == true"))))))
      ;; extra keys are domain-prefixed, lowercase and outside kubernetes.io.
      (let ((extra (jwt-test-issuer "https://j.example")))
        (setf (gethash "extra" (gethash "claimMappings" extra))
              (vector (gr8s.resources::core-object "key" "kubernetes.io/tenant" "valueExpression" "claims.tenant")))
        (is (search "domain-prefixed" (refused extra)))))))

(test external-jwts-authenticate-as-upstream-maps-them
  (let* ((rsa-pair (multiple-value-list (ironclad:generate-key-pair :rsa :num-bits 2048)))
         (rsa (first rsa-pair))
         (rsa-n (getf (ironclad:destructure-public-key (second rsa-pair)) :n))
         ;; ironclad picks its own public exponent, not always 65537.
         (rsa-e (getf (ironclad:destructure-public-key (second rsa-pair)) :e))
         (ec (multiple-value-list (ironclad:generate-key-pair :secp256r1)))
         (ec-point (getf (ironclad:destructure-public-key (second ec)) :y))
         (fetches 0)
         (gr8s.resources::*jwt-fetch*
           (lambda (url ca-file)
             (declare (ignore ca-file))
             (incf fetches)
             (cond
               ((search "openid-configuration" url)
                (gr8s.resources::core-object "jwks_uri" (concatenate 'string (subseq url 0 (search "/.well-known" url)) "/jwks")))
               (t (gr8s.resources::core-object
                   "keys" (vector (gr8s.resources::core-object
                                   "kid" "rsa1" "kty" "RSA"
                                   "n" (gr8s.resources::base64url-encode (ironclad:integer-to-octets rsa-n))
                                   "e" (gr8s.resources::base64url-encode (ironclad:integer-to-octets rsa-e)))
                                  (gr8s.resources::core-object
                                   "kid" "ec1" "kty" "EC" "crv" "P-256"
                                   "x" (gr8s.resources::base64url-encode (subseq ec-point 1 33))
                                   "y" (gr8s.resources::base64url-encode (subseq ec-point 33 65)))))))))
         (rule-issuer (jwt-test-issuer "https://issuer.example"
                                       "claimValidationRules" (vector (gr8s.resources::core-object "claim" "hd" "requiredValue" "example.com"))))
         (issuers (gr8s.resources::parse-authentication-configuration (jwt-test-config rule-issuer)))
         (now 1800000000))
    (flet ((claims (&rest overrides)
             (let ((claims (gr8s.resources::core-object
                            "iss" "https://issuer.example" "aud" "gr8s" "sub" "u-42" "email" "ann@example.com"
                            "email_verified" t "groups" #("dev" "ops") "hd" "example.com"
                            "exp" (+ now 600) "nbf" (- now 10))))
               (loop for (key value) on overrides by #'cddr
                     do (if (eq value :absent) (remhash key claims) (setf (gethash key claims) value)))
               claims))
           (rs (claims &optional (kid "rsa1"))
             (jwt-test-token (gr8s.resources::core-object "alg" "RS256" "kid" kid) claims
                             (lambda (message) (jwt-test-rsa-sign rsa message))))
           (es (claims)
             (jwt-test-token (gr8s.resources::core-object "alg" "ES256" "kid" "ec1") claims
                             (lambda (message) (ironclad:sign-message (first ec) (ironclad:digest-sequence :sha256 message)))))
           (user (token) (gr8s.resources::authenticate-external-jwt token :issuers issuers :now now)))
      ;; A good token, RSA or EC: the mapped user, in system:authenticated.
      (let ((identity (user (rs (claims)))))
        (is (equal "oidc:ann@example.com" (gr8s.resources::api-user-identity-username identity)))
        (is (equal "u-42" (gr8s.resources::api-user-identity-uid identity)))
        (is (equalp #("oidc:dev" "oidc:ops" "system:authenticated") (gr8s.resources::api-user-identity-groups identity))))
      (is (equal "oidc:ann@example.com" (gr8s.resources::api-user-identity-username (user (es (claims))))))
      ;; The keys were fetched once and reused.
      (is (= 2 fetches))
      ;; Each check refuses.
      (is (null (user (rs (claims "aud" "other")))))
      (is (null (user (rs (claims "iss" "https://elsewhere.example")))))
      (is (null (user (rs (claims "exp" (- now 1))))))
      (is (null (user (rs (claims "nbf" (+ now 60))))))
      (is (null (user (rs (claims "hd" "other.com")))))
      (is (null (user (rs (claims "email_verified" nil)))))
      (is (null (user (rs (claims "email" :absent)))))
      (let ((token (rs (claims))))
        (is (null (user (concatenate 'string (subseq token 0 (- (length token) 4)) "AAAA")))))
      ;; A key the issuer doesn't publish: fetched for again, after the rate limit.
      (is (null (user (rs (claims) "rsa-unknown"))))
      ;; audience may be one of several in an array.
      (is (user (rs (claims "aud" #("x" "gr8s"))))))
    ;; With no configuration, nothing external authenticates.
    (is (null (gr8s.resources::authenticate-external-jwt "a.b.c" :issuers nil)))))

(test cel-maps-and-validates-external-jwt-users
  (let* ((ec (multiple-value-list (ironclad:generate-key-pair :secp256r1)))
         (ec-point (getf (ironclad:destructure-public-key (second ec)) :y))
         (gr8s.resources::*jwt-fetch*
           (lambda (url ca-file)
             (declare (ignore ca-file))
             (if (search "openid-configuration" url)
                 (gr8s.resources::core-object "jwks_uri" "https://cel.example/jwks")
                 (gr8s.resources::core-object
                  "keys" (vector (gr8s.resources::core-object
                                  "kid" "ec1" "kty" "EC" "crv" "P-256"
                                  "x" (gr8s.resources::base64url-encode (subseq ec-point 1 33))
                                  "y" (gr8s.resources::base64url-encode (subseq ec-point 33 65))))))))
         (entry (gr8s.resources::core-object
                 "issuer" (gr8s.resources::core-object "url" "https://cel.example" "audiences" #("gr8s"))
                 "claimValidationRules" (vector (gr8s.resources::core-object "expression" "claims.hd == 'example.com'"
                                                                             "message" "wrong domain"))
                 "claimMappings" (gr8s.resources::core-object
                                  "username" (gr8s.resources::core-object "expression" "claims.sub + '@corp'")
                                  "groups" (gr8s.resources::core-object "expression" "claims.roles.map(r, 'role:' + r)")
                                  "uid" (gr8s.resources::core-object "expression" "claims.sub")
                                  "extra" (vector (gr8s.resources::core-object "key" "example.com/tenant"
                                                                               "valueExpression" "claims.tenant")))
                 "userValidationRules" (vector (gr8s.resources::core-object
                                                "expression" "!user.username.startsWith('system:')"
                                                "message" "no system users"))))
         (issuers (gr8s.resources::parse-authentication-configuration (jwt-test-config entry)))
         (now 1800000000))
    (flet ((token (&rest overrides)
             (let ((claims (gr8s.resources::core-object
                            "iss" "https://cel.example" "aud" "gr8s" "sub" "ann" "hd" "example.com"
                            "roles" #("dev" "ops") "tenant" "blue" "exp" (+ now 600))))
               (loop for (key value) on overrides by #'cddr do (setf (gethash key claims) value))
               (gr8s.resources::authenticate-external-jwt
                (jwt-test-token (gr8s.resources::core-object "alg" "ES256" "kid" "ec1") claims
                                (lambda (message) (ironclad:sign-message (first ec) (ironclad:digest-sequence :sha256 message))))
                :issuers issuers :now now))))
      (let ((identity (token)))
        (is (equal "ann@corp" (gr8s.resources::api-user-identity-username identity)))
        (is (equal "ann" (gr8s.resources::api-user-identity-uid identity)))
        (is (equalp #("role:dev" "role:ops" "system:authenticated") (gr8s.resources::api-user-identity-groups identity)))
        (is (equalp #("blue") (gethash "example.com/tenant" (gr8s.resources::api-user-identity-extra identity)))))
      ;; The claim rule's expression, and the user rule over the mapped user, both refuse.
      (is (null (token "hd" "other.com")))
      (is (null (token "sub" "system:admin")))
      ;; An expression that fails refuses the token rather than mapping nothing.
      (is (null (token "roles" 42))))))

(defun jwt-test-pss-sign (private-key digest-name message)
  "MESSAGE's RSASSA-PSS signature under PRIVATE-KEY, MGF1 and salt over DIGEST-NAME (RFC 8017 9.1.1)."
  (destructuring-bind (&key d n &allow-other-keys) (ironclad:destructure-private-key private-key)
    (let* ((em-bits (1- (integer-length n)))
           (em-length (ceiling em-bits 8))
           (h-length (ironclad:digest-length digest-name))
           (salt (ironclad:random-data h-length))
           (h (ironclad:digest-sequence digest-name (concatenate '(vector (unsigned-byte 8)) (make-array 8 :initial-element 0)
                                                                 (ironclad:digest-sequence digest-name message) salt)))
           (db (concatenate '(vector (unsigned-byte 8)) (make-array (- em-length h-length h-length 2) :initial-element 0) #(1) salt))
           (masked (map '(vector (unsigned-byte 8)) #'logxor db (gr8s.resources::mgf1 digest-name h (length db)))))
      (setf (aref masked 0) (logand (aref masked 0) (ash #xff (- (- (* 8 em-length) em-bits)))))
      (ironclad:integer-to-octets
       (ironclad:expt-mod (ironclad:octets-to-integer (concatenate '(vector (unsigned-byte 8)) masked h #(#xbc))) d n)
       :n-bits (* 8 (ceiling (integer-length n) 8))))))

(test pss-and-es384-signatures-verify
  (multiple-value-bind (private public) (ironclad:generate-key-pair :rsa :num-bits 2048)
    (destructuring-bind (&key e n) (ironclad:destructure-public-key public)
      (let ((message (trivial-utf-8:string-to-utf-8-bytes "header.payload")))
        (dolist (case '(("PS256" :sha256) ("PS384" :sha384) ("PS512" :sha512)))
          (let ((signature (jwt-test-pss-sign private (second case) message)))
            (is-true (gr8s.resources::jws-signature-valid-p (first case) (list :rsa n e) message signature))
            (is-false (gr8s.resources::jws-signature-valid-p
                       (first case) (list :rsa n e) (trivial-utf-8:string-to-utf-8-bytes "header.other") signature))))
        ;; PS and RS don't verify each other's signatures.
        (is-false (gr8s.resources::jws-signature-valid-p "RS256" (list :rsa n e) message
                                                         (jwt-test-pss-sign private :sha256 message))))))
  (multiple-value-bind (private public) (ironclad:generate-key-pair :secp384r1)
    (let* ((point (getf (ironclad:destructure-public-key public) :y))
           (key (gr8s.resources::jwk-public-key
                 (gr8s.resources::core-object "kty" "EC" "crv" "P-384"
                                              "x" (gr8s.resources::base64url-encode (subseq point 1 49))
                                              "y" (gr8s.resources::base64url-encode (subseq point 49 97)))))
           (message (trivial-utf-8:string-to-utf-8-bytes "header.payload"))
           (signature (ironclad:sign-message private (ironclad:digest-sequence :sha384 message))))
      (is (eq :ec384 (first key)))
      (is-true (gr8s.resources::jws-signature-valid-p "ES384" key message signature))
      (is-false (gr8s.resources::jws-signature-valid-p "ES256" key message signature)))))

(test anonymous-requests-follow-the-authentication-configuration
  (let ((saved gr8s.resources::*authentication-anonymous*))
    (unwind-protect
         (flet ((anonymous (section)
                  (gr8s.resources::parse-authentication-anonymous section)))
           (is (null (anonymous nil)))
           (is (null (anonymous (gr8s.resources::core-object "enabled" nil))))
           (is (eq :all (anonymous (gr8s.resources::core-object "enabled" t))))
           (is (equal '("/livez" "/readyz")
                      (anonymous (gr8s.resources::core-object "enabled" t "conditions"
                                                              (vector (gr8s.resources::core-object "path" "/livez")
                                                                      (gr8s.resources::core-object "path" "/readyz"))))))
           (signals error (anonymous (gr8s.resources::core-object "enabled" nil "conditions"
                                                                  (vector (gr8s.resources::core-object "path" "/livez")))))
           (signals error (anonymous (gr8s.resources::core-object "enabled" t "conditions"
                                                                  (vector (gr8s.resources::core-object "path" "/x")
                                                                          (gr8s.resources::core-object "path" "/x")))))
           ;; Unauthenticated requests become system:anonymous only where allowed.
           (setf gr8s.resources::*authentication-anonymous* '("/livez"))
           (let ((identity (gr8s.resources::anonymous-identity-for "/livez")))
             (is (equal "system:anonymous" (gr8s.resources::api-user-identity-username identity)))
             (is (equalp #("system:unauthenticated") (gr8s.resources::api-user-identity-groups identity))))
           (is (null (gr8s.resources::anonymous-identity-for "/api/v1/secrets")))
           (setf gr8s.resources::*authentication-anonymous* nil)
           (is (null (gr8s.resources::anonymous-identity-for "/livez"))))
      (setf gr8s.resources::*authentication-anonymous* saved))))

(test authentication-configuration-reloads-when-valid
  (let ((path (format nil "/tmp/gr8s-authn-~D.yaml" (random 1000000000)))
        (saved (list gr8s.resources::*jwt-authenticators* gr8s.resources::*authentication-anonymous*)))
    (flet ((write-config (text) (with-open-file (out path :direction :output :if-exists :supersede) (write-string text out))))
      (unwind-protect
           (let ((first "apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
- issuer: {url: https://one.example, audiences: [gr8s]}
  claimMappings: {username: {claim: sub, prefix: ''}}
"))
             (write-config first)
             (setf gr8s.resources::*jwt-authenticators* nil)
             ;; Unchanged text: nothing to do.
             (is (equal first (gr8s.resources::reload-authentication-configuration path first)))
             (is (null gr8s.resources::*jwt-authenticators*))
             ;; A valid change is installed.
             (let ((second (concatenate 'string first "- issuer: {url: https://two.example, audiences: [gr8s]}
  claimMappings: {username: {claim: sub, prefix: ''}}
")))
               (write-config second)
               (is (equal second (gr8s.resources::reload-authentication-configuration path first)))
               (is (equal '("https://one.example" "https://two.example")
                          (mapcar #'gr8s.resources::jwt-issuer-url gr8s.resources::*jwt-authenticators*)))
               ;; An invalid one is refused and the running configuration kept.
               (write-config "apiVersion: apiserver.config.k8s.io/v1
kind: AuthenticationConfiguration
jwt:
- issuer: {url: http://insecure.example, audiences: [gr8s]}
  claimMappings: {username: {claim: sub, prefix: ''}}
")
               (is (equal second (gr8s.resources::reload-authentication-configuration path second)))
               (is (= 2 (length gr8s.resources::*jwt-authenticators*)))))
        (setf gr8s.resources::*jwt-authenticators* (first saved)
              gr8s.resources::*authentication-anonymous* (second saved))
        (ignore-errors (delete-file path))))))
