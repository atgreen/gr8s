;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; An external service account token signer (KEP-740). With
;;;; --service-account-signing-endpoint, the API server holds no signing key: it asks the
;;;; signer's ExternalJWTSigner gRPC service, over a Unix socket, to sign each token's
;;;; claims, checks the header it returns as upstream's plugin does, and verifies tokens and
;;;; publishes the OIDC JWKS from the public keys the signer's FetchKeys returns, refetched
;;;; when its refresh hint passes or a token names a key not yet known. The signer's
;;;; Metadata bounds how long a token may live.

(in-package #:gr8s.resources)

(defvar *external-jwt-signer* nil
  "The external token signer's Unix socket path, from --service-account-signing-endpoint, or NIL.")

(defvar *external-jwt-max-seconds* nil
  "The longest a token the external signer signs may live, from its Metadata.")

(defvar *external-jwt-keys* '()
  "The external signer's public keys, ((kid key exclude-from-oidc) ...), KEY as JWK-PUBLIC-KEY makes them.")

(defvar *external-jwt-keys-fetched* 0 "When the keys were last fetched, in internal time.")

(defvar *external-jwt-refresh-seconds* 60 "How long fetched keys stand, from the signer's refresh hint.")

(defvar *external-jwt-lock* (bt:make-lock "gr8s external JWT signer"))

(defparameter +external-jwt-timeout-seconds+ 10)

(defun external-jwt-call (method request)
  "Call METHOD of the external signer with REQUEST, returning its response, or signal an error."
  (let ((channel (gr8s.protocol:make-unix-grpc-channel *external-jwt-signer* :timeout +external-jwt-timeout-seconds+)))
    (unwind-protect
         (multiple-value-bind (response status)
             (funcall method (gr8s.externaljwt.v1::make-external-jwt-signer-stub channel) request
                      :timeout +external-jwt-timeout-seconds+)
           (unless (eql status ag-grpc:+grpc-status-ok+)
             (error "external JWT signer ~A failed with gRPC status ~A" *external-jwt-signer* status))
           response)
      (ag-grpc:channel-close channel))))

(defun spki-der-public-key (der)
  "The JWK-PUBLIC-KEY form of a PKIX SubjectPublicKeyInfo DER key: (:rsa n e), (:ec256 point),
(:ec384 point) or (:ec521 point); NIL for one of another kind."
  (let* ((spki (pure-tls::parse-subject-public-key-info (pure-tls::parse-der (coerce der '(simple-array (unsigned-byte 8) (*))))))
         (algorithm (getf spki :algorithm))
         (bits (getf spki :public-key)))
    (case algorithm
      (:rsa-encryption
       (let ((parts (pure-tls::asn1-children (pure-tls::parse-der (coerce bits '(simple-array (unsigned-byte 8) (*)))))))
         (list :rsa (pure-tls::asn1-node-value (first parts)) (pure-tls::asn1-node-value (second parts)))))
      (:prime256v1 (list :ec256 (coerce bits '(vector (unsigned-byte 8)))))
      (:secp384r1 (list :ec384 (coerce bits '(vector (unsigned-byte 8)))))
      (:secp521r1 (list :ec521 (coerce bits '(vector (unsigned-byte 8))))))))

(defun fetch-external-jwt-keys ()
  "Fetch the external signer's public keys and refresh hint. Call with the lock held."
  (let ((response (external-jwt-call #'gr8s.externaljwt.v1::external-jwt-signer-fetch-keys
                                     (make-instance 'gr8s.externaljwt.v1::fetch-keys-request))))
    (setf *external-jwt-keys*
          (loop for key in (gr8s.externaljwt.v1::keys response)
                for parsed = (ignore-errors (spki-der-public-key (gr8s.externaljwt.v1::key key)))
                when parsed
                  collect (list (gr8s.externaljwt.v1::key-id key) parsed
                                (gr8s.externaljwt.v1::exclude-from-oidc-discovery key)))
          *external-jwt-refresh-seconds* (max 1 (or (gr8s.externaljwt.v1::refresh-hint-seconds response) 60))
          *external-jwt-keys-fetched* (get-internal-real-time))))

(defun external-jwt-keys (&optional kid)
  "The external signer's public keys, refetched when its refresh hint has passed, or when KID
isn't among them and they weren't fetched in the last second; the old ones stay on a failure."
  (bt:with-lock-held (*external-jwt-lock*)
    (let ((age (/ (- (get-internal-real-time) *external-jwt-keys-fetched*) internal-time-units-per-second)))
      (when (or (>= age *external-jwt-refresh-seconds*)
                (and kid (not (assoc kid *external-jwt-keys* :test #'equal)) (>= age 1)))
        (handler-case (fetch-external-jwt-keys)
          (error (condition) (format *error-output* "gr8s: fetching external JWT signer keys: ~A~%" condition))))
      *external-jwt-keys*)))

(defun configure-external-jwt-signer (path)
  "Use the external signer at the Unix socket PATH, or none for NIL: read its Metadata and keys
now, so a signer that can't be reached stops the API server from starting."
  (setf *external-jwt-signer* path *external-jwt-max-seconds* nil *external-jwt-keys* '()
        *external-jwt-keys-fetched* 0)
  (when path
    (let ((metadata (external-jwt-call #'gr8s.externaljwt.v1::external-jwt-signer-metadata
                                       (make-instance 'gr8s.externaljwt.v1::metadata-request))))
      (setf *external-jwt-max-seconds* (let ((seconds (gr8s.externaljwt.v1::max-token-expiration-seconds metadata)))
                                         (and (integerp seconds) (plusp seconds) seconds))))
    (bt:with-lock-held (*external-jwt-lock*) (fetch-external-jwt-keys))
    path))

(defun external-jwt-validate-header (segment)
  "Check the header the signer returned as upstream's plugin does: alg, kid and typ only, typ
JWT, a kid of at most 1KB, an algorithm it allows, and a key not excluded from OIDC discovery."
  (let* ((decoded (base64url-decode segment))
         (header (and decoded (ignore-errors (com.inuoe.jzon:parse decoded)))))
    (unless (hash-table-p header) (error "while unwrapping header: not a JSON object"))
    (maphash (lambda (name value) (declare (ignore value))
               (unless (member name '("alg" "kid" "typ") :test #'equal)
                 (error "while parsing header JSON: unknown field ~S" name)))
             header)
    (let ((kid (gethash "kid" header)))
      (unless (equal "JWT" (gethash "typ" header)) (error "bad type"))
      (unless (and (stringp kid) (plusp (length kid))) (error "key id missing"))
      (when (> (length kid) 1024) (error "key id longer than 1 kb"))
      (unless (member (gethash "alg" header) '("RS256" "ES256" "ES384" "ES512") :test #'equal)
        (error "bad signing algorithm ~S" (gethash "alg" header)))
      (when (third (assoc kid (external-jwt-keys kid) :test #'equal))
        (error "key used for signing JWT (kid: ~A) is excluded from OIDC discovery docs" kid)))))

(defun external-jwt-sign (claims)
  "The compact token carrying CLAIMS, signed by the external signer."
  (let* ((payload (jwt-json-segment claims))
         (response (external-jwt-call #'gr8s.externaljwt.v1::external-jwt-signer-sign
                                      (make-instance 'gr8s.externaljwt.v1::sign-jwt-request :claims payload)))
         (header (gr8s.externaljwt.v1::header response))
         (signature (gr8s.externaljwt.v1::signature response)))
    (external-jwt-validate-header header)
    (when (zerop (length signature)) (error "empty signature returned"))
    (concatenate 'string header "." payload "." signature)))

(defun external-jwt-verify (token)
  "TOKEN's claims when one of the external signer's keys signed it, otherwise NIL."
  (let ((parts (uiop:split-string token :separator '(#\.))))
    (when (= 3 (length parts))
      (let* ((header (ignore-errors (com.inuoe.jzon:parse (base64url-decode (first parts)))))
             (signature (base64url-decode (third parts)))
             (kid (and (hash-table-p header) (gethash "kid" header)))
             (key (and (stringp kid) (second (assoc kid (external-jwt-keys kid) :test #'equal)))))
        (when (and key signature
                   (jws-signature-valid-p (gethash "alg" header) key
                                          (trivial-utf-8:string-to-utf-8-bytes (concatenate 'string (first parts) "." (second parts)))
                                          signature))
          (ignore-errors (com.inuoe.jzon:parse (base64url-decode (second parts)))))))))

(defun external-jwt-key-algorithm (key)
  (case (first key) (:rsa "RS256") (:ec256 "ES256") (:ec384 "ES384") (:ec521 "ES512")))

(defun external-jwt-jwks-object ()
  "The JWKS of the external signer's keys that may be discovered, in key-id order."
  (core-object
   "keys"
   (coerce
    (loop for (kid key exclude) in (sort (copy-list (external-jwt-keys)) #'string< :key #'first)
          unless exclude
            collect (if (eq :rsa (first key))
                        (core-object "use" "sig" "kty" "RSA" "alg" "RS256" "kid" kid
                                     "n" (base64url-encode (ironclad:integer-to-octets (second key)))
                                     "e" (base64url-encode (ironclad:integer-to-octets (third key))))
                        (let* ((point (second key)) (size (ecase (first key) (:ec256 32) (:ec384 48) (:ec521 66))))
                          (core-object "use" "sig" "kty" "EC" "crv" (ecase size (32 "P-256") (48 "P-384") (66 "P-521"))
                                       "alg" (external-jwt-key-algorithm key) "kid" kid
                                       "x" (base64url-encode (subseq point 1 (1+ size)))
                                       "y" (base64url-encode (subseq point (1+ size) (1+ (* 2 size))))))))
    'vector)))

(defun external-jwt-signing-algorithms ()
  "The algorithms the external signer's discoverable keys sign with, sorted."
  (sort (remove-duplicates (loop for (nil key exclude) in (external-jwt-keys)
                                 unless exclude collect (external-jwt-key-algorithm key))
                           :test #'equal)
        #'string<))
