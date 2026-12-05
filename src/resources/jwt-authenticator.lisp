;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Structured authentication (KEP-3331): `gr8s serve --authentication-config` takes
;;;; upstream's AuthenticationConfiguration and authenticates bearer JWTs from the
;;;; external issuers it lists, as kube-apiserver's JWT authenticator does. Each issuer's
;;;; keys come from its OIDC discovery document and JWKS, fetched over HTTPS against its
;;;; certificateAuthority (or the system roots) and re-fetched when a token names a key
;;;; not yet seen. A token is accepted when its signature (RS256, RS384, RS512 or ES256)
;;;; verifies, its iss is the issuer, its aud holds one of the issuer's audiences, it is
;;;; within exp and nbf, and its claims meet the claimValidationRules. Its claims then map
;;;; to the username, groups and uid, with their prefixes, and the user is in
;;;; system:authenticated. CEL expressions in the configuration aren't supported yet and
;;;; are refused when the file is read, rather than ignored.

(in-package #:gr8s.resources)

(defparameter +authentication-config-api-versions+
  '("apiserver.config.k8s.io/v1" "apiserver.config.k8s.io/v1beta1" "apiserver.config.k8s.io/v1alpha1"))

(defparameter +jwt-key-refetch-seconds+ 10
  "Least time between fetching an issuer's keys again for a key ID it hasn't published.")

(defparameter +jwt-key-refresh-seconds+ 3600
  "How long an issuer's keys are used before they are fetched again regardless.")

(defstruct jwt-issuer
  url discovery-url audiences ca-file
  (rules '())                          ; (claim . required-value) pairs
  username-claim (username-prefix "") groups-claim (groups-prefix "") uid-claim
  (keys nil) (fetched-at 0) (lock (bt:make-lock "gr8s JWT issuer keys")))

(defvar *jwt-authenticators* nil
  "The JWT issuers --authentication-config lists, in order, or NIL.")

(defun authentication-config-error (control &rest arguments)
  (error "authentication configuration: ~?" control arguments))

(defun authentication-https-url-p (text)
  "True when TEXT is an https URL with a host and no query, fragment or user information."
  (and (stringp text) (uiop:string-prefix-p "https://" text)
       (> (length text) 8)
       (not (find #\? text)) (not (find #\# text))
       (not (find #\@ (subseq text 8 (or (position #\/ text :start 8) (length text)))))))

(defun authentication-mapping-claim (mapping path &key required)
  "The claim a claimMappings entry names, refusing an expression and requiring a prefix with a claim."
  (cond
    ((not (hash-table-p mapping))
     (when required (authentication-config-error "~A: Required value" path))
     (values nil nil))
    ((gethash "expression" mapping)
     (authentication-config-error "~A.expression: CEL claim mappings are not supported yet; use claim and prefix" path))
    (t
     (let ((claim (gethash "claim" mapping)) (prefix (gethash "prefix" mapping)))
       (cond ((and (stringp claim) (plusp (length claim)))
              (unless (stringp prefix)
                (authentication-config-error "~A.prefix: Required value: required when claim is set" path))
              (values claim prefix))
             (required (authentication-config-error "~A: Required value: claim or expression is required" path))
             (t (values nil nil)))))))

(defun write-issuer-ca-file (pem)
  "A file holding the certificateAuthority PEM, for verifying the issuer's TLS."
  (let ((path (format nil "/tmp/gr8s-jwt-ca-~A.pem"
                      (octets-to-hex (ironclad:digest-sequence :sha256 (trivial-utf-8:string-to-utf-8-bytes pem))))))
    (with-open-file (out path :direction :output :if-exists :supersede)
      (write-string pem out))
    path))

(defun parse-authentication-configuration (object)
  "The JWT-ISSUER list in the decoded AuthenticationConfiguration OBJECT, checked as upstream's
ValidateAuthenticationConfiguration checks it; signals an error naming what is wrong."
  (unless (hash-table-p object) (authentication-config-error "must be an AuthenticationConfiguration object"))
  (unless (member (gethash "apiVersion" object) +authentication-config-api-versions+ :test #'equal)
    (authentication-config-error "apiVersion ~S is not one of ~{~A~^, ~}" (gethash "apiVersion" object)
                                 +authentication-config-api-versions+))
  (unless (equal "AuthenticationConfiguration" (gethash "kind" object))
    (authentication-config-error "kind ~S must be AuthenticationConfiguration" (gethash "kind" object)))
  (when (gethash "anonymous" object)
    (authentication-config-error "anonymous: not supported yet"))
  (let ((seen '()))
    (loop for entry across (let ((jwt (gethash "jwt" object))) (if (vectorp jwt) jwt #()))
          for index from 0
          for path = (format nil "jwt[~D]" index)
          collect
          (let* ((issuer (gethash "issuer" entry))
                 (url (and (hash-table-p issuer) (gethash "url" issuer)))
                 (audiences (and (hash-table-p issuer) (gethash "audiences" issuer)))
                 (mappings (gethash "claimMappings" entry)))
            (unless (authentication-https-url-p url)
              (authentication-config-error "~A.issuer.url: Invalid value: ~S: URL scheme must be https, with no query, fragment or user" path url))
            (when (member url seen :test #'equal)
              (authentication-config-error "~A.issuer.url: Duplicate value: ~S" path url))
            (push url seen)
            (unless (and (vectorp audiences) (plusp (length audiences)) (every #'stringp audiences))
              (authentication-config-error "~A.issuer.audiences: Required value: at least one issuer.audiences is required" path))
            (when (and (> (length audiences) 1) (not (equal "MatchAny" (gethash "audienceMatchPolicy" issuer))))
              (authentication-config-error "~A.issuer.audienceMatchPolicy: Invalid value: ~S: audienceMatchPolicy must be MatchAny for multiple audiences"
                                           path (gethash "audienceMatchPolicy" issuer)))
            (let ((discovery (gethash "discoveryURL" issuer)))
              (when (and discovery (not (authentication-https-url-p discovery)))
                (authentication-config-error "~A.issuer.discoveryURL: Invalid value: ~S: URL scheme must be https" path discovery)))
            (when (gethash "userValidationRules" entry)
              (authentication-config-error "~A.userValidationRules: not supported yet" path))
            (when (and (hash-table-p mappings) (gethash "extra" mappings))
              (authentication-config-error "~A.claimMappings.extra: not supported yet" path))
            (multiple-value-bind (username-claim username-prefix)
                (authentication-mapping-claim (and (hash-table-p mappings) (gethash "username" mappings))
                                              (format nil "~A.claimMappings.username" path) :required t)
              (multiple-value-bind (groups-claim groups-prefix)
                  (authentication-mapping-claim (and (hash-table-p mappings) (gethash "groups" mappings))
                                                (format nil "~A.claimMappings.groups" path))
                (let ((uid (and (hash-table-p mappings) (gethash "uid" mappings))))
                  (when (and (hash-table-p uid) (gethash "expression" uid))
                    (authentication-config-error "~A.claimMappings.uid.expression: CEL claim mappings are not supported yet" path))
                  (make-jwt-issuer
                   :url url :discovery-url (gethash "discoveryURL" issuer)
                   :audiences (coerce audiences 'list)
                   :ca-file (let ((pem (gethash "certificateAuthority" issuer)))
                              (and (stringp pem) (plusp (length pem)) (write-issuer-ca-file pem)))
                   :rules (loop for rule across (let ((rules (gethash "claimValidationRules" entry)))
                                                  (if (vectorp rules) rules #()))
                                for rule-index from 0
                                collect (progn
                                          (when (gethash "expression" rule)
                                            (authentication-config-error "~A.claimValidationRules[~D].expression: not supported yet"
                                                                         path rule-index))
                                          (unless (and (stringp (gethash "claim" rule)) (plusp (length (gethash "claim" rule))))
                                            (authentication-config-error "~A.claimValidationRules[~D].claim: Required value"
                                                                         path rule-index))
                                          (cons (gethash "claim" rule) (gethash "requiredValue" rule ""))))
                   :username-claim username-claim :username-prefix username-prefix
                   :groups-claim groups-claim :groups-prefix (or groups-prefix "")
                   :uid-claim (and (hash-table-p uid) (gethash "claim" uid))))))))))

(defun load-authentication-configuration-file (path)
  "The JWT issuers in the YAML or JSON AuthenticationConfiguration at PATH."
  (parse-authentication-configuration
   (handler-case (parse-yaml (uiop:read-file-string path))
     (kubernetes-error (condition)
       (authentication-config-error "~A: ~A" path (kubernetes-error-message condition))))))

;;; Keys

(defvar *jwt-fetch*
  (lambda (url ca-file)
    (multiple-value-bind (body status)
        (drakma:http-request url :verify :required :ca-file ca-file :connection-timeout 10
                                 :want-stream nil :force-binary t :redirect nil :user-agent "gr8s")
      (unless (eql status 200) (error "GET ~A answered ~A" url status))
      (com.inuoe.jzon:parse body)))
  "Fetch a URL's JSON over verified HTTPS; tests replace it.")

(defun jwk-public-key (jwk)
  "A (kind . key) for the JSON Web Key JWK: (:rsa n e) or (:ec256 point), or NIL for one not usable."
  (flet ((integer (field) (let ((octets (base64url-decode (gethash field jwk ""))))
                            (and octets (plusp (length octets)) (ironclad:octets-to-integer octets)))))
    (cond
      ((equal "RSA" (gethash "kty" jwk))
       (let ((n (integer "n")) (e (integer "e")))
         (and n e (list :rsa n e))))
      ((and (equal "EC" (gethash "kty" jwk)) (equal "P-256" (gethash "crv" jwk)))
       (let ((x (base64url-decode (gethash "x" jwk ""))) (y (base64url-decode (gethash "y" jwk ""))))
         (and (= 32 (length x)) (= 32 (length y))
              (list :ec256 (concatenate '(vector (unsigned-byte 8)) #(4) x y))))))))

(defun fetch-jwt-issuer-keys (issuer)
  "ISSUER's keys by ID, from its discovery document's jwks_uri."
  (let* ((base (string-right-trim "/" (or (jwt-issuer-discovery-url issuer) (jwt-issuer-url issuer))))
         (discovery (funcall *jwt-fetch* (if (jwt-issuer-discovery-url issuer)
                                             base
                                             (concatenate 'string base "/.well-known/openid-configuration"))
                             (jwt-issuer-ca-file issuer)))
         (jwks-uri (and (hash-table-p discovery) (gethash "jwks_uri" discovery))))
    (unless (and (stringp jwks-uri) (uiop:string-prefix-p "https://" jwks-uri))
      (error "issuer ~A's discovery document has no https jwks_uri" (jwt-issuer-url issuer)))
    (let ((jwks (funcall *jwt-fetch* jwks-uri (jwt-issuer-ca-file issuer))))
      (loop for jwk across (or (and (hash-table-p jwks) (gethash "keys" jwks)) #())
            for key = (and (hash-table-p jwk) (jwk-public-key jwk))
            when key collect (cons (gethash "kid" jwk) key)))))

(defun jwt-issuer-key (issuer kid now)
  "ISSUER's key for KID, fetching its keys when they are stale or KID is new to them."
  (bt:with-lock-held ((jwt-issuer-lock issuer))
    (flet ((find-key () (cdr (if kid
                                 (assoc kid (jwt-issuer-keys issuer) :test #'equal)
                                 (first (jwt-issuer-keys issuer))))))
      (or (and (< (- now (jwt-issuer-fetched-at issuer)) +jwt-key-refresh-seconds+) (find-key))
          (when (>= (- now (jwt-issuer-fetched-at issuer)) +jwt-key-refetch-seconds+)
            (let ((keys (handler-case (fetch-jwt-issuer-keys issuer)
                          (error (condition)
                            (format *error-output* "gr8s JWT issuer ~A keys: ~A~%" (jwt-issuer-url issuer) condition)
                            nil))))
              (setf (jwt-issuer-fetched-at issuer) now)
              (when keys (setf (jwt-issuer-keys issuer) keys))
              (find-key)))))))

;;; Signatures

(defparameter +rsa-digest-info-prefixes+
  `((:sha256 . ,(ironclad:hex-string-to-byte-array "3031300d060960864801650304020105000420"))
    (:sha384 . ,(ironclad:hex-string-to-byte-array "3041300d060960864801650304020205000430"))
    (:sha512 . ,(ironclad:hex-string-to-byte-array "3051300d060960864801650304020305000440")))
  "The DER DigestInfo before each digest in an EMSA-PKCS1-v1_5 encoding.")

(defun rsa-pkcs1-verify-p (n e digest-name message signature)
  "True when SIGNATURE is MESSAGE's RSASSA-PKCS1-v1_5 signature under the key (N, E)."
  (let ((length (ceiling (integer-length n) 8)))
    (and (= (length signature) length)
         (let* ((m (ironclad:expt-mod (ironclad:octets-to-integer signature) e n))
                (encoded (ironclad:integer-to-octets m :n-bits (* 8 length)))
                (expected (concatenate '(vector (unsigned-byte 8))
                                       (cdr (assoc digest-name +rsa-digest-info-prefixes+))
                                       (ironclad:digest-sequence digest-name message)))
                (padding (- length (length expected) 3)))
           (and (>= padding 8)
                (= 0 (aref encoded 0)) (= 1 (aref encoded 1))
                (every (lambda (octet) (= octet #xff)) (subseq encoded 2 (+ 2 padding)))
                (= 0 (aref encoded (+ 2 padding)))
                (ironclad:constant-time-equal (coerce (subseq encoded (+ 3 padding)) '(simple-array (unsigned-byte 8) (*)))
                                              (coerce expected '(simple-array (unsigned-byte 8) (*)))))))))

(defun jws-signature-valid-p (alg key message signature)
  "True when SIGNATURE is MESSAGE's ALG signature under KEY, an entry of JWK-PUBLIC-KEY."
  (let ((message (coerce message '(simple-array (unsigned-byte 8) (*))))
        (signature (coerce signature '(simple-array (unsigned-byte 8) (*)))))
    (ignore-errors
     (cond
       ((and (eq :rsa (first key)) (member alg '("RS256" "RS384" "RS512") :test #'equal))
        (rsa-pkcs1-verify-p (second key) (third key)
                            (cdr (assoc alg '(("RS256" . :sha256) ("RS384" . :sha384) ("RS512" . :sha512)) :test #'equal))
                            message signature))
       ((and (eq :ec256 (first key)) (equal alg "ES256") (= 64 (length signature)))
        (ironclad:verify-signature (ironclad:make-public-key :secp256r1 :y (coerce (second key) '(simple-array (unsigned-byte 8) (*))))
                                   (ironclad:digest-sequence :sha256 message) signature))))))

;;; Tokens

(defun jwt-claim-strings (value)
  "VALUE, a claim, as a list of strings: a string alone, or an array of strings."
  (cond ((stringp value) (list value))
        ((and (vectorp value) (every #'stringp value)) (coerce value 'list))))

(defun jwt-issuer-identity (issuer claims)
  "The user ISSUER's mappings make of CLAIMS, or NIL when the claims don't satisfy them."
  (let* ((username-value (gethash (jwt-issuer-username-claim issuer) claims))
         (groups (and (jwt-issuer-groups-claim issuer)
                      (mapcar (lambda (group) (concatenate 'string (jwt-issuer-groups-prefix issuer) group))
                              (jwt-claim-strings (gethash (jwt-issuer-groups-claim issuer) claims)))))
         (uid (and (jwt-issuer-uid-claim issuer) (gethash (jwt-issuer-uid-claim issuer) claims))))
    (when (and (stringp username-value) (plusp (length username-value))
               ;; As upstream: an email username needs email_verified true when the token says.
               (or (not (equal "email" (jwt-issuer-username-claim issuer)))
                   (not (nth-value 1 (gethash "email_verified" claims)))
                   (eq t (gethash "email_verified" claims)))
               (every (lambda (rule)
                        (let ((value (gethash (car rule) claims)))
                          (equal value (cdr rule))))
                      (jwt-issuer-rules issuer)))
      (make-api-user-identity
       :username (concatenate 'string (jwt-issuer-username-prefix issuer) username-value)
       :uid (and (stringp uid) (plusp (length uid)) uid)
       :groups (coerce (remove-duplicates (append groups (list "system:authenticated")) :test #'equal :from-end t)
                       'vector)))))

(defun authenticate-external-jwt (token &key (issuers *jwt-authenticators*) (now (unix-time-now)))
  "The user an external issuer's JWT TOKEN authenticates, as kube-apiserver's JWT authenticator
does, or NIL."
  (when issuers
    (let ((parts (uiop:split-string token :separator '(#\.))))
      (when (= 3 (length parts))
        (let* ((header (ignore-errors (com.inuoe.jzon:parse (base64url-decode (first parts)))))
               (payload (base64url-decode (second parts)))
               (claims (and payload (ignore-errors (com.inuoe.jzon:parse payload))))
               (issuer (and (hash-table-p claims)
                            (find (gethash "iss" claims) issuers :key #'jwt-issuer-url :test #'equal))))
          (when (and issuer (hash-table-p header))
            (let* ((alg (gethash "alg" header))
                   (key (jwt-issuer-key issuer (gethash "kid" header) now))
                   (signature (base64url-decode (third parts)))
                   (audiences (jwt-claim-strings (gethash "aud" claims)))
                   (exp (gethash "exp" claims)) (nbf (gethash "nbf" claims)))
              (when (and key signature
                         (jws-signature-valid-p alg key (trivial-utf-8:string-to-utf-8-bytes
                                                         (concatenate 'string (first parts) "." (second parts)))
                                                signature)
                         (intersection audiences (jwt-issuer-audiences issuer) :test #'equal)
                         (realp exp) (< now exp)
                         (or (null nbf) (and (realp nbf) (>= now nbf))))
                (jwt-issuer-identity issuer claims)))))))))

(defun authenticate-bearer-token (store token &optional audiences)
  "The identity a bearer TOKEN authenticates: one of the cluster's ServiceAccount credentials,
else, without AUDIENCES of its own, a JWT from an issuer --authentication-config lists."
  (or (authenticate-service-account-token store token audiences)
      (and (null audiences) (stringp token) (<= (length token) 16384)
           (ignore-errors (authenticate-external-jwt token)))))
