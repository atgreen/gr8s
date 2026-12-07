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
;;;; system:authenticated. CEL expressions may take the place of claims in the mappings
;;;; and validation rules, map extra fields, and validate the mapped user
;;;; (userValidationRules), compiled when the file is read.

(in-package #:gr8s.resources)

(defparameter +authentication-config-api-versions+
  '("apiserver.config.k8s.io/v1" "apiserver.config.k8s.io/v1beta1" "apiserver.config.k8s.io/v1alpha1"))

(defparameter +jwt-key-refetch-seconds+ 10
  "Least time between fetching an issuer's keys again for a key ID it hasn't published.")

(defparameter +jwt-key-refresh-seconds+ 3600
  "How long an issuer's keys are used before they are fetched again regardless.")

(defstruct jwt-issuer
  url discovery-url audiences ca-file
  ;; Claim rules, each (:claim name required-value) or (:expression program message).
  (rules '())
  ;; Mappings, each (:claim name prefix), (:expression program) or NIL.
  username groups uid
  (extra '())                          ; (key . program) pairs
  (user-rules '())                     ; (program . message) pairs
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

(defun compile-authentication-expression (expression path variable)
  "EXPRESSION compiled with VARIABLE (claims or user) declared, or an error naming PATH."
  (unless (and (stringp expression) (plusp (length expression)))
    (authentication-config-error "~A: Required value" path))
  (handler-case (let ((*cel-declared-variables* (list variable)))
                  (compile-cel-expression expression))
    (cel-compile-error (condition)
      (authentication-config-error "~A: Invalid value: ~S: compilation failed: ~A" path expression condition))))

(defun authentication-mapping (mapping path &key required)
  "A claimMappings entry as (:claim name prefix) or (:expression program), checked as upstream:
claim and expression exclusive, a prefix required with a claim and refused with an expression."
  (if (not (hash-table-p mapping))
      (when required (authentication-config-error "~A: Required value: claim or expression is required" path))
      (let ((claim (gethash "claim" mapping)) (expression (gethash "expression" mapping))
            (prefix (gethash "prefix" mapping)))
        (cond
          ((and (stringp claim) (plusp (length claim)) (stringp expression) (plusp (length expression)))
           (authentication-config-error "~A: Invalid value: claim and expression can't both be set" path))
          ((and (stringp claim) (plusp (length claim)))
           (unless (stringp prefix)
             (authentication-config-error "~A.prefix: Required value: required when claim is set" path))
           (list :claim claim prefix))
          ((and (stringp expression) (plusp (length expression)))
           (when (and (stringp prefix) (plusp (length prefix)))
             (authentication-config-error "~A.prefix: Invalid value: may not be specified when expression is set" path))
           (list :expression (compile-authentication-expression expression (format nil "~A.expression" path) "claims")))
          (required (authentication-config-error "~A: Required value: claim or expression is required" path))))))

(defun extra-key-valid-p (key)
  "True when KEY is a lowercase domain-prefixed path outside kubernetes.io and k8s.io, as upstream requires."
  (and (stringp key) (string= key (string-downcase key))
       (let ((slash (position #\/ key)))
         (and slash (plusp slash) (< (1+ slash) (length key))
              (let ((domain (subseq key 0 slash)))
                (and (find #\. domain)
                     (notany (lambda (reserved)
                               (or (string= domain reserved) (uiop:string-suffix-p domain (concatenate 'string "." reserved))))
                             '("kubernetes.io" "k8s.io"))))))))

(defun write-issuer-ca-file (pem)
  "A file holding the certificateAuthority PEM, for verifying the issuer's TLS."
  (let ((path (format nil "/tmp/gr8s-jwt-ca-~A.pem"
                      (octets-to-hex (ironclad:digest-sequence :sha256 (trivial-utf-8:string-to-utf-8-bytes pem))))))
    (with-open-file (out path :direction :output :if-exists :supersede)
      (write-string pem out))
    path))

(defvar *authentication-anonymous* nil
  "What --authentication-config allows unauthenticated requests: NIL, the default here, refuses
them; :all lets every path through as system:anonymous; a list of paths lets just those.")

(defun parse-authentication-anonymous (anonymous)
  "The anonymous section, checked as upstream checks it: conditions only when enabled, each a
unique non-empty path."
  (cond
    ((null anonymous) nil)
    ((not (hash-table-p anonymous)) (authentication-config-error "anonymous: must be an object"))
    (t
     (let ((enabled (eq t (gethash "enabled" anonymous)))
           (conditions (let ((value (gethash "conditions" anonymous))) (if (vectorp value) (coerce value 'list) nil))))
       (when (and conditions (not enabled))
         (authentication-config-error "anonymous.conditions: Invalid value: enabled should be set to true when conditions are defined"))
       (let ((paths (loop for condition in conditions
                          for index from 0
                          for path = (and (hash-table-p condition) (gethash "path" condition))
                          do (unless (and (stringp path) (plusp (length path)))
                               (authentication-config-error "anonymous.conditions[~D].path: Required value" index))
                          collect path)))
         (when (/= (length paths) (length (remove-duplicates paths :test #'string=)))
           (authentication-config-error "anonymous.conditions: Duplicate value"))
         (cond ((not enabled) nil)
               (paths paths)
               (t :all)))))))

(defun anonymous-identity-for (path)
  "The system:anonymous identity when --authentication-config allows unauthenticated requests to
PATH, as upstream's anonymous authenticator gives it; NIL otherwise."
  (let ((allowed *authentication-anonymous*))
    (when (or (eq allowed :all) (and (listp allowed) (member path allowed :test #'string=)))
      (make-api-user-identity :username "system:anonymous" :groups (vector "system:unauthenticated")))))

(defun parse-authentication-configuration (object)
  "The JWT-ISSUER list in the decoded AuthenticationConfiguration OBJECT, checked as upstream's
ValidateAuthenticationConfiguration checks it, CEL expressions compiled; signals an error naming
what is wrong."
  (unless (hash-table-p object) (authentication-config-error "must be an AuthenticationConfiguration object"))
  (unless (member (gethash "apiVersion" object) +authentication-config-api-versions+ :test #'equal)
    (authentication-config-error "apiVersion ~S is not one of ~{~A~^, ~}" (gethash "apiVersion" object)
                                 +authentication-config-api-versions+))
  (unless (equal "AuthenticationConfiguration" (gethash "kind" object))
    (authentication-config-error "kind ~S must be AuthenticationConfiguration" (gethash "kind" object)))
  (setf *authentication-anonymous* (parse-authentication-anonymous (gethash "anonymous" object)))
  (flet ((array-of (value) (if (vectorp value) value #())))
    (let ((seen '()))
      (loop for entry across (array-of (gethash "jwt" object))
            for index from 0
            for path = (format nil "jwt[~D]" index)
            collect
            (let* ((issuer (gethash "issuer" entry))
                   (url (and (hash-table-p issuer) (gethash "url" issuer)))
                   (audiences (and (hash-table-p issuer) (gethash "audiences" issuer)))
                   (mappings (let ((value (gethash "claimMappings" entry))) (if (hash-table-p value) value (core-object))))
                   (username (gethash "username" mappings)))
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
              ;; As upstream: a username expression reading claims.email must check email_verified
              ;; somewhere, since the claim-based email check doesn't apply to expressions.
              (let ((username-expression (and (hash-table-p username) (gethash "expression" username))))
                (when (and (stringp username-expression) (search "claims.email" username-expression)
                           (notany (lambda (text) (and (stringp text) (search "claims.email_verified" text)))
                                   (append (list username-expression)
                                           (map 'list (lambda (extra) (gethash "valueExpression" extra)) (array-of (gethash "extra" mappings)))
                                           (map 'list (lambda (rule) (gethash "expression" rule)) (array-of (gethash "claimValidationRules" entry))))))
                  (authentication-config-error "~A.claimMappings.username.expression: Invalid value: ~S: claims.email_verified must be used in claimMappings.username.expression or claimMappings.extra[*].valueExpression or claimValidationRules[*].expression when claimMappings.username.expression is using claims.email"
                                               path username-expression)))
              (let ((uid (gethash "uid" mappings)))
                (when (and (hash-table-p uid) (gethash "prefix" uid))
                  (authentication-config-error "~A.claimMappings.uid.prefix: Forbidden" path))
                (make-jwt-issuer
                 :url url :discovery-url (gethash "discoveryURL" issuer)
                 :audiences (coerce audiences 'list)
                 :ca-file (let ((pem (gethash "certificateAuthority" issuer)))
                            (and (stringp pem) (plusp (length pem)) (write-issuer-ca-file pem)))
                 :rules (loop for rule across (array-of (gethash "claimValidationRules" entry))
                              for rule-path = (format nil "~A.claimValidationRules[~D]" path (position rule (array-of (gethash "claimValidationRules" entry))))
                              collect (let ((claim (gethash "claim" rule)) (expression (gethash "expression" rule)))
                                        (cond
                                          ((and (stringp claim) (plusp (length claim)) expression)
                                           (authentication-config-error "~A: Invalid value: claim and expression can't both be set" rule-path))
                                          ((and (stringp claim) (plusp (length claim)))
                                           (list :claim claim (gethash "requiredValue" rule "")))
                                          (expression
                                           (list :expression (compile-authentication-expression expression (format nil "~A.expression" rule-path) "claims")
                                                 (gethash "message" rule)))
                                          (t (authentication-config-error "~A: Required value: claim or expression is required" rule-path)))))
                 :username (authentication-mapping username (format nil "~A.claimMappings.username" path) :required t)
                 :groups (authentication-mapping (gethash "groups" mappings) (format nil "~A.claimMappings.groups" path))
                 :uid (authentication-mapping (and (hash-table-p uid)
                                                   (let ((copy (copy-core-object uid)))
                                                     ;; A uid claim takes no prefix.
                                                     (unless (gethash "expression" copy) (setf (gethash "prefix" copy) ""))
                                                     copy))
                                              (format nil "~A.claimMappings.uid" path))
                 :extra (loop for extra across (array-of (gethash "extra" mappings))
                              for extra-index from 0
                              for key = (gethash "key" extra)
                              collect (progn
                                        (unless (extra-key-valid-p key)
                                          (authentication-config-error "~A.claimMappings.extra[~D].key: Invalid value: ~S: must be a lowercase domain-prefixed path outside kubernetes.io and k8s.io"
                                                                       path extra-index key))
                                        (cons key (compile-authentication-expression
                                                   (gethash "valueExpression" extra)
                                                   (format nil "~A.claimMappings.extra[~D].valueExpression" path extra-index)
                                                   "claims"))))
                 :user-rules (loop for rule across (array-of (gethash "userValidationRules" entry))
                                   for rule-index from 0
                                   collect (cons (compile-authentication-expression
                                                  (gethash "expression" rule)
                                                  (format nil "~A.userValidationRules[~D].expression" path rule-index)
                                                  "user")
                                                 (gethash "message" rule))))))))))

(defun load-authentication-configuration-file (path)
  "The JWT issuers in the YAML or JSON AuthenticationConfiguration at PATH; its anonymous section
goes to *AUTHENTICATION-ANONYMOUS*."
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
  "A (kind . key) for the JSON Web Key JWK: (:rsa n e), or (:ec256 point), (:ec384 point) or
(:ec521 point), or NIL for one not usable."
  (flet ((integer (field) (let ((octets (base64url-decode (gethash field jwk ""))))
                            (and octets (plusp (length octets)) (ironclad:octets-to-integer octets)))))
    (cond
      ((equal "RSA" (gethash "kty" jwk))
       (let ((n (integer "n")) (e (integer "e")))
         (and n e (list :rsa n e))))
      ((and (equal "EC" (gethash "kty" jwk)) (member (gethash "crv" jwk) '("P-256" "P-384" "P-521") :test #'equal))
       (let* ((x (base64url-decode (gethash "x" jwk ""))) (y (base64url-decode (gethash "y" jwk "")))
              (curve (gethash "crv" jwk))
              (size (cond ((equal "P-256" curve) 32) ((equal "P-384" curve) 48) (t 66))))
         (and (= size (length x)) (= size (length y))
              (list (case size (32 :ec256) (48 :ec384) (t :ec521)) (concatenate '(vector (unsigned-byte 8)) #(4) x y))))))))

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

(defun mgf1 (digest-name seed length)
  "LENGTH octets of the MGF1 mask of SEED with DIGEST-NAME (RFC 8017 B.2.1)."
  (let ((output (make-array 0 :element-type '(unsigned-byte 8) :adjustable t :fill-pointer 0)))
    (loop for counter from 0
          while (< (length output) length)
          do (loop for octet across (ironclad:digest-sequence
                                     digest-name (concatenate '(vector (unsigned-byte 8)) seed
                                                              (ironclad:integer-to-octets counter :n-bits 32)))
                   do (vector-push-extend octet output)))
    (subseq output 0 length)))

(defun rsa-pss-verify-p (n e digest-name message signature)
  "True when SIGNATURE is MESSAGE's RSASSA-PSS signature under (N, E), with MGF1 over DIGEST-NAME
and a salt as long as the digest, as JWA's PS256, PS384 and PS512 use (RFC 8017 9.1.2)."
  (let* ((mod-bits (integer-length n))
         (em-bits (1- mod-bits))
         (em-length (ceiling em-bits 8))
         (h-length (ironclad:digest-length digest-name)))
    (and (= (length signature) (ceiling mod-bits 8))
         (>= em-length (+ h-length h-length 2))
         (let* ((em (ironclad:integer-to-octets
                     (ironclad:expt-mod (ironclad:octets-to-integer signature) e n) :n-bits (* 8 em-length)))
                (masked (subseq em 0 (- em-length h-length 1)))
                (h (subseq em (- em-length h-length 1) (1- em-length)))
                (db (map '(vector (unsigned-byte 8)) #'logxor masked (mgf1 digest-name h (length masked))))
                (zeros (- em-length h-length h-length 2))
                (top-bits (- (* 8 em-length) em-bits)))
           (and (= #xbc (aref em (1- em-length)))
                (zerop (ash (aref masked 0) (- (- 8 top-bits))))
                (progn (setf (aref db 0) (logand (aref db 0) (ash #xff (- top-bits)))) t)
                (every #'zerop (subseq db 0 zeros))
                (= 1 (aref db zeros))
                (let ((salt (subseq db (1+ zeros))))
                  (ironclad:constant-time-equal
                   (coerce h '(simple-array (unsigned-byte 8) (*)))
                   (ironclad:digest-sequence
                    digest-name (concatenate '(vector (unsigned-byte 8)) (make-array 8 :initial-element 0)
                                             (ironclad:digest-sequence digest-name message) salt)))))))))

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
       ((and (eq :rsa (first key)) (member alg '("PS256" "PS384" "PS512") :test #'equal))
        (rsa-pss-verify-p (second key) (third key)
                          (cdr (assoc alg '(("PS256" . :sha256) ("PS384" . :sha384) ("PS512" . :sha512)) :test #'equal))
                          message signature))
       ((and (eq :ec256 (first key)) (equal alg "ES256") (= 64 (length signature)))
        (ironclad:verify-signature (ironclad:make-public-key :secp256r1 :y (coerce (second key) '(simple-array (unsigned-byte 8) (*))))
                                   (ironclad:digest-sequence :sha256 message) signature))
       ((and (eq :ec384 (first key)) (equal alg "ES384") (= 96 (length signature)))
        (ironclad:verify-signature (ironclad:make-public-key :secp384r1 :y (coerce (second key) '(simple-array (unsigned-byte 8) (*))))
                                   (ironclad:digest-sequence :sha384 message) signature))
       ((and (eq :ec521 (first key)) (equal alg "ES512") (= 132 (length signature)))
        (ironclad:verify-signature (ironclad:make-public-key :secp521r1 :y (coerce (second key) '(simple-array (unsigned-byte 8) (*))))
                                   (ironclad:digest-sequence :sha512 message) signature))))))

;;; Tokens

(defun jwt-claim-strings (value)
  "VALUE, a claim, as a list of strings: a string alone, or an array of strings."
  (cond ((stringp value) (list value))
        ((and (vectorp value) (every #'stringp value)) (coerce value 'list))))

(defun jwt-cel-value (program variable value)
  "PROGRAM's value with VARIABLE bound to VALUE, or :error when it fails."
  (handler-case (with-cel-budget (1000000)
                  (evaluate-cel-value program (list (cons variable value))))
    (error () :error)))

(defun jwt-mapped-strings (mapping claims)
  "The strings MAPPING gives for CLAIMS: a claim's string or list, prefixed, or an expression's;
:error when an expression fails or gives something else."
  (case (first mapping)
    (:claim (mapcar (lambda (value) (concatenate 'string (third mapping) value))
                    (jwt-claim-strings (gethash (second mapping) claims))))
    (:expression (let ((value (jwt-cel-value (second mapping) "claims" claims)))
                   (cond ((eq value :error) :error)
                         ((stringp value) (if (plusp (length value)) (list value) nil))
                         ((and (vectorp value) (every #'stringp value)) (coerce value 'list))
                         ((listp value) (if (every #'stringp value) value :error))
                         (t :error))))))

(defun jwt-issuer-identity (issuer claims)
  "The user ISSUER's mappings make of CLAIMS, or NIL when the claims don't satisfy its rules or
mappings, as upstream's JWT authenticator decides."
  (block identity
    ;; claimValidationRules: a claim's required value, or an expression that must be true.
    (dolist (rule (jwt-issuer-rules issuer))
      (unless (ecase (first rule)
                (:claim (equal (gethash (second rule) claims) (third rule)))
                (:expression (eq t (jwt-cel-value (second rule) "claims" claims))))
        (return-from identity nil)))
    (let* ((username-mapping (jwt-issuer-username issuer))
           (usernames (jwt-mapped-strings username-mapping claims))
           (username (and (listp usernames) (= 1 (length usernames)) (first usernames)))
           (groups (if (jwt-issuer-groups issuer) (jwt-mapped-strings (jwt-issuer-groups issuer) claims) nil))
           (uids (if (jwt-issuer-uid issuer) (jwt-mapped-strings (jwt-issuer-uid issuer) claims) nil))
           (extra (core-object)))
      (when (or (null username) (zerop (length username)) (eq groups :error) (eq uids :error)
                (and (listp uids) (rest uids)))
        (return-from identity nil))
      ;; As upstream: an email username claim needs email_verified true when the token says.
      (when (and (eq :claim (first username-mapping)) (equal "email" (second username-mapping))
                 (nth-value 1 (gethash "email_verified" claims))
                 (not (eq t (gethash "email_verified" claims))))
        (return-from identity nil))
      (loop for (key . program) in (jwt-issuer-extra issuer)
            for values = (jwt-mapped-strings (list :expression program) claims)
            do (cond ((eq values :error) (return-from identity nil))
                     (values (setf (gethash key extra) (coerce values 'vector)))))
      (let* ((uid (first uids))
             (all-groups (coerce (remove-duplicates (append groups (list "system:authenticated")) :test #'equal :from-end t)
                                 'vector))
             (user (core-object "username" username "uid" (or uid "")
                                "groups" (coerce groups 'vector) "extra" extra)))
        ;; userValidationRules see the mapped user.
        (dolist (rule (jwt-issuer-user-rules issuer))
          (unless (eq t (jwt-cel-value (car rule) "user" user))
            (return-from identity nil)))
        (make-api-user-identity :username username :uid (and uid (plusp (length uid)) uid)
                                :groups all-groups
                                :extra (and (plusp (hash-table-count extra)) extra))))))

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

(defvar *note-authentication-reload* (lambda (status) (declare (ignore status)))
  "Count an automatic reload of the authentication configuration ending in a status; the API
server's metrics set it.")

(defparameter +authentication-config-reload-seconds+ 60
  "How often --authentication-config is checked for changes, as kube-apiserver reloads it.")

(defun reload-authentication-configuration (path last-text)
  "Read PATH again and, when its text changed from LAST-TEXT and it is valid, install it as the
running configuration. Returns the text now in force; an invalid change is reported and the
configuration already running kept, as kube-apiserver keeps it."
  (let ((text (ignore-errors (uiop:read-file-string path))))
    (if (or (null text) (equal text last-text))
        last-text
        (let ((anonymous *authentication-anonymous*))
          (handler-case
              (let ((issuers (parse-authentication-configuration
                              (handler-case (parse-yaml text)
                                (kubernetes-error (condition)
                                  (authentication-config-error "~A: ~A" path (kubernetes-error-message condition)))))))
                (setf *jwt-authenticators* issuers)
                (funcall *note-authentication-reload* "success")
                (format *error-output* "gr8s: reloaded authentication configuration ~A~%" path)
                text)
            (error (condition)
              (setf *authentication-anonymous* anonymous)
              (funcall *note-authentication-reload* "failure")
              (format *error-output* "gr8s: keeping the running authentication configuration; ~A~%" condition)
              last-text))))))

(defun start-authentication-config-reloader (path)
  "Watch the --authentication-config file at PATH, reloading it when it changes, in a thread
that runs as long as the server."
  (let ((text (ignore-errors (uiop:read-file-string path))))
    (bt:make-thread (lambda ()
                      (loop (sleep +authentication-config-reload-seconds+)
                            (setf text (reload-authentication-configuration path text))))
                    :name "gr8s authentication config reloader")))

(defun authenticate-bearer-token (store token &optional audiences)
  "The identity a bearer TOKEN authenticates: one of the cluster's ServiceAccount credentials,
else, without AUDIENCES of its own, a JWT from an issuer --authentication-config lists."
  (or (authenticate-service-account-token store token audiences)
      (and (null audiences) (stringp token) (<= (length token) 16384)
           (ignore-errors (authenticate-external-jwt token)))))
