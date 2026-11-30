;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Credential injection (podster-wv1w.3, docs/design-agent-egress.md): the node
;;;; egress proxy adds a credential from a Secret to the requests a SecurityProfile
;;;; matches, so the Pod never holds it. The Pod may send any placeholder; the proxy
;;;; overwrites the named headers on every matching request, and only those, which is
;;;; what keeps a stolen placeholder -- or a credential sent to the wrong host --
;;;; worthless.
;;;;
;;;; This file is the node's model: which profiles select a Pod, which rule matches a
;;;; request, and the header value a rule renders. The proxy (src/controllers/
;;;; egress-proxy.lisp) does the TLS and HTTP. The node agent already reads the Secrets
;;;; of the Pods it runs, so injecting for them gives it no new authority.

(in-package #:gr8s.network)

(defstruct (injection-rule (:constructor make-injection-rule
                               (&key name profile namespace priority domains schemes paths methods
                                     headers template secret-name secret-key
                                     (kind :api-key) access-token-key refresh-token-key user ports
                                     signature-namespaces)))
  "One SecurityProfile rule as the proxy applies it. PATHS is a list of (:prefix or
:exact . path); SCHEMES, METHODS and PATHS are NIL for any. KIND :api-key overwrites
HEADERS with TEMPLATE rendered from SECRET-KEY; :oauth-refresh exchanges the Secret's
REFRESH-TOKEN-KEY in a refresh request and keeps the tokens it returns (podster-kn03);
:client-certificate presents the Secret's tls.crt and tls.key on the upstream TLS
handshake (podster-wv1w.32), and :ssh-key logs in to the host's SSH on PORTS as USER
(the client's when NIL) with the Secret's ssh-privatekey through the bastion, checking
its known_hosts (podster-wv1w.31, .36): both match by host alone. :signing-key has
the node's agent sign the Pod's SSHSIG blobs in SIGNATURE-NAMESPACES with the Secret's
ssh-privatekey (podster-0ii.4): it is for no host, so DOMAINS is NIL."
  name profile namespace priority domains schemes paths methods headers template secret-name secret-key
  kind access-token-key refresh-token-key user ports signature-namespaces)

(defstruct (security-profile-spec (:constructor make-security-profile-spec (&key name namespace selector rules)))
  name namespace selector rules)

(defun %sp-strings (value) (and (vectorp value) (coerce value 'list)))

(defun %sp-ports (value)
  "The TCP ports VALUE lists, ignoring what isn't one."
  (and (vectorp value)
       (remove-if-not (lambda (port) (and (integerp port) (<= 1 port 65535))) (coerce value 'list))))

(defun security-profile-specs-from-objects (objects)
  "Parse stored or projected SecurityProfiles into security-profile-specs, one
injection-rule per (rule, match) pair."
  (loop for object in objects
        for metadata = (gethash "metadata" object)
        for spec = (gethash "spec" object)
        when (hash-table-p spec)
          collect (let ((name (gethash "name" metadata)) (namespace (gethash "namespace" metadata))
                        (priority (gethash "priority" spec 1000)))
                    (make-security-profile-spec
                     :name name :namespace namespace :selector (gethash "selector" spec (core-object))
                     :rules
                     (loop for rule across (gethash "rules" spec #())
                           for transformation = (gethash "tokenTransformation" (gethash "actions" rule (core-object)))
                           for secret = (and transformation
                                             (gethash "secret" (gethash "credentialRef" transformation (core-object))))
                           for api-key = (and transformation (gethash "apiKey" transformation))
                           for refresh = (and transformation (equal "OAuthRefresh" (gethash "type" transformation))
                                              (gethash "oauthRefresh" transformation (core-object)))
                           for certificate = (and transformation
                                                  (equal "ClientCertificate" (gethash "type" transformation)))
                           for ssh-key = (and transformation (equal "SSHKey" (gethash "type" transformation))
                                              (gethash "sshKey" transformation (core-object)))
                           for signing-key = (and transformation (equal "SigningKey" (gethash "type" transformation))
                                                  (gethash "signingKey" transformation (core-object)))
                           ;; A signing key is for no host, so it has no matches: one rule.
                           when (and secret signing-key)
                             collect (make-injection-rule
                                      :name (gethash "name" rule) :profile name :namespace namespace
                                      :priority priority :kind :signing-key
                                      :secret-name (gethash "name" secret)
                                      :signature-namespaces
                                      (or (%sp-strings (gethash "namespaces" signing-key)) '("git")))
                           when (and secret (not signing-key) (or api-key refresh certificate ssh-key))
                             append (loop for match across (gethash "match" rule #())
                                          ;; A certificate or SSH key covers the whole connection, so
                                          ;; a match narrowed to paths or methods can't hold: it is
                                          ;; dropped, and the host gets nothing.
                                          unless (and (or certificate ssh-key) (or (plusp (length (gethash "paths" match #())))
                                                                      (plusp (length (gethash "methods" match #())))))
                                          collect (make-injection-rule
                                                   :name (gethash "name" rule) :profile name :namespace namespace
                                                   :priority priority
                                                   :domains (%sp-strings (gethash "domains" match))
                                                   :schemes (%sp-strings (gethash "schemes" match))
                                                   :methods (mapcar #'string-upcase (%sp-strings (gethash "methods" match)))
                                                   :paths (loop for path across (gethash "paths" match #())
                                                                collect (cons (if (equal (gethash "type" path "Prefix") "Exact")
                                                                                  :exact :prefix)
                                                                              (gethash "value" path)))
                                                   :kind (cond (refresh :oauth-refresh)
                                                               (certificate :client-certificate)
                                                               (ssh-key :ssh-key)
                                                               (t :api-key))
                                                   :headers (and api-key (%sp-strings (gethash "names" (gethash "targetHeaders" api-key))))
                                                   :template (and api-key (gethash "template" (gethash "value" api-key)))
                                                   :secret-name (gethash "name" secret)
                                                   :secret-key (gethash "key" secret)
                                                   :access-token-key (and refresh (gethash "accessTokenKey" refresh "accessToken"))
                                                   :refresh-token-key (and refresh (gethash "refreshTokenKey" refresh "refreshToken"))
                                                   :user (and ssh-key (gethash "user" ssh-key))
                                                   :ports (and ssh-key
                                                               (multiple-value-bind (ports given) (gethash "ports" ssh-key)
                                                                 (if given (%sp-ports ports) '(22)))))))))))

(defun security-profile-selects-pod-p (profile pod)
  (and (equal (security-profile-spec-namespace profile) (np-pod-namespace pod))
       (np-selector-matches-p (security-profile-spec-selector profile) (np-pod-labels pod))))

(defun pod-injection-rules (pod profiles)
  "The injection rules of the PROFILES selecting POD, lower priority first (then by
profile name), each profile's in written order."
  (loop for profile in (stable-sort (remove-if-not (lambda (profile) (security-profile-selects-pod-p profile pod))
                                                   profiles)
                                    (lambda (a b)
                                      (let ((pa (injection-rule-priority (first (security-profile-spec-rules a))))
                                            (pb (injection-rule-priority (first (security-profile-spec-rules b)))))
                                        (if (eql pa pb)
                                            (string< (security-profile-spec-name a) (security-profile-spec-name b))
                                            (< (or pa 1000) (or pb 1000))))))
        append (security-profile-spec-rules profile)))

(defun pod-credential-hosts (pod profiles)
  "The domain patterns POD's injected credentials are bound to, in rule order, once each."
  (remove-duplicates (loop for rule in (pod-injection-rules pod profiles)
                           append (copy-list (injection-rule-domains rule)))
                     :test #'equal :from-end t))

(defun client-certificate-rule (rules host)
  "The first of RULES presenting a client certificate to HOST (podster-wv1w.32), or NIL."
  (find-if (lambda (rule)
             (and (eq :client-certificate (injection-rule-kind rule))
                  (some (lambda (domain) (egress-domain-matches-p domain host)) (injection-rule-domains rule))))
           rules))

(defun ssh-key-rule (rules host port)
  "The first of RULES logging in to HOST's SSH on PORT with a key (podster-wv1w.31,
.36), or NIL."
  (find-if (lambda (rule)
             (and (eq :ssh-key (injection-rule-kind rule))
                  (member port (injection-rule-ports rule))
                  (some (lambda (domain) (egress-domain-matches-p domain host)) (injection-rule-domains rule))))
           rules))

(defun signing-key-rule (rules)
  "The first of RULES signing with a key (podster-0ii.4), or NIL."
  (find :signing-key rules :key #'injection-rule-kind))

(defun injection-host-p (rules host)
  "True when one of RULES names HOST for TLS or HTTP: the proxy must terminate TLS for
it. An SSH key's rule doesn't: it is for the host's SSH."
  (some (lambda (rule)
          (and (not (eq :ssh-key (injection-rule-kind rule)))
               (some (lambda (domain) (egress-domain-matches-p domain host)) (injection-rule-domains rule))))
        rules))

;;; A path-scoped rule binds a credential to part of a host's API, so it must compare the
;;; path the upstream will act on (podster-g4nm.10). A raw prefix of the request-target
;;; doesn't: /repos/acme/widgets would match /repos/acme/widgets-secret, and
;;; /repos/acme/widgets/../../user/keys, %2e%2e, //, ;params or an absolute-URI target
;;; name another resource once the upstream normalizes them. Such a target is refused
;;; rather than guessed at, and a prefix matches only at a segment boundary.

(define-condition injection-path-ambiguous (error)
  ((path :initarg :path :reader injection-path-ambiguous-path))
  (:report (lambda (condition stream)
             (format stream "request-target ~S is not a plain path a path-scoped credential rule can match"
                     (injection-path-ambiguous-path condition))))
  (:documentation "Signalled when a request for a host whose path-scoped rule could apply
names a target that rule can't safely compare: the request is refused, not injected."))

(defun injection-path-ambiguous-p (path)
  "True when PATH, a request-target without its query, isn't a plain origin-form path:
it doesn't begin with /, or holds an empty, . or .. segment, a ;parameter, a backslash,
a fragment, a control or space character, or a percent-encoded dot, slash, backslash or
overlong UTF-8 lead byte, any of which an upstream may resolve to another resource."
  (or (zerop (length path))
      (char/= (char path 0) #\/)
      (search "//" path)
      (find-if (lambda (char) (or (member char '(#\; #\\ #\#)) (<= (char-code char) 32) (= (char-code char) 127)))
               path)
      (some (lambda (encoded) (search encoded path :test #'char-equal))
            '("%2e" "%2f" "%5c" "%c0" "%c1" "%00"))
      (some (lambda (segment) (member segment '("." "..") :test #'string=))
            (cl-ppcre:split "/" path))))

(defun injection-path-prefix-p (prefix path)
  "True when PREFIX, a rule's Prefix path, covers PATH: equal to it, or a leading part
ending at a / (in PREFIX, or the next character of PATH)."
  (let ((end (length prefix)))
    (and (>= (length path) end)
         (string= prefix path :end2 end)
         (or (= end (length path))
             (and (plusp end) (char= (char prefix (1- end)) #\/))
             (char= (char path end) #\/)))))

(defun matching-injection-rule (rules host scheme method path)
  "The first of RULES matching a request for PATH (without its query) by METHOD to HOST
over SCHEME, or NIL."
  (first (matching-injection-rules rules host scheme method path)))

(defun matching-injection-rules (rules host scheme method path)
  "Those of RULES matching a request for PATH (without its query) by METHOD to HOST over
SCHEME, in order. Signals INJECTION-PATH-AMBIGUOUS when a path-scoped rule otherwise
matches and PATH isn't a plain path (INJECTION-PATH-AMBIGUOUS-P), so the request is
refused rather than matched by a raw prefix (podster-g4nm.10)."
  (let ((path (subseq path 0 (or (position #\? path) (length path)))))
    (remove-if-not (lambda (rule)
               (and (some (lambda (domain) (egress-domain-matches-p domain host)) (injection-rule-domains rule))
                    (or (null (injection-rule-schemes rule)) (member scheme (injection-rule-schemes rule) :test #'equal))
                    (or (null (injection-rule-methods rule))
                        (member (string-upcase method) (injection-rule-methods rule) :test #'equal))
                    (or (null (injection-rule-paths rule))
                        (progn
                          (when (injection-path-ambiguous-p path)
                            (error 'injection-path-ambiguous :path path))
                          (some (lambda (entry)
                                  (destructuring-bind (type . value) entry
                                    (if (eq type :exact)
                                        (string= value path)
                                        (injection-path-prefix-p value path))))
                                (injection-rule-paths rule))))))
             rules)))

;;; Stand-ins (podster-wv1w.27). A credential whose Secret records its stand-in is
;;; swapped in only where a request carries that stand-in -- in any header, or inside
;;; Basic auth -- in place of it, as the client wrote it: the stand-in names the
;;; credential, so a Pod may hold several for one host, and a request without it gets
;;; none. Its rule's binding still holds. A Secret without one keeps the rule's header
;;; overwrite, as a SecurityProfile says.

(defparameter +stand-in-annotation+ "gr8s.io/stand-in"
  "The annotation on a credential's Secret recording the stand-in its Pod holds.")

(defparameter +stand-in-expires-annotation+ "gr8s.io/stand-in-expires"
  "The annotation on a credential's Secret recording, as an RFC 3339 UTC time, when its
stand-in stops being swapped (podster-wv1w.30). Without it the stand-in lasts as long
as the Secret, which gr8 deletes when the run ends.")

(defparameter +stand-in-scanner+ (cl-ppcre:create-scanner "gr8_[0-9a-f]{32}")
  "A stand-in gr8 mints (podster-wv1w.30): gr8_ and 32 hex digits, after any prefix
shaping it like the real token. KeyFence's shape, with gr8's own prefix, so a real
KeyFence kf_ token passes through.")

(defparameter +stand-in-marker+ "gr8s-injected-"
  "What a stand-in of the older form contains, before at least 16 random characters.
Logins' placeholders still hold gr8s-injected.")

(defun stand-in-p (text)
  "Whether TEXT carries a gr8 stand-in of either form, or a login's placeholder."
  (and (stringp text)
       (or (search "gr8s-injected" text) (cl-ppcre:scan +stand-in-scanner+ text))
       t))

(defun secret-annotation (secret name)
  "SECRET's annotation NAME, or NIL."
  (let* ((metadata (gethash "metadata" secret))
         (annotations (and (hash-table-p metadata) (gethash "annotations" metadata)))
         (value (and (hash-table-p annotations) (gethash name annotations))))
    (and (stringp value) value)))

(defun secret-stand-in (secret)
  "The stand-in SECRET's annotation records, or NIL. Only one gr8 could have minted
counts -- gr8_ and 32 hex digits, or +STAND-IN-MARKER+ and 16 characters after it -- since
a short one could match text by chance."
  (let* ((stand-in (secret-annotation secret +stand-in-annotation+))
         (at (and stand-in (search +stand-in-marker+ stand-in))))
    (and stand-in
         (or (cl-ppcre:scan +stand-in-scanner+ stand-in)
             (and at (>= (- (length stand-in) at (length +stand-in-marker+)) 16)))
         stand-in)))

(defun parse-utc-time (text)
  "The universal time of TEXT, an RFC 3339 time in UTC (YYYY-MM-DDThh:mm:ss, then any
fraction, then Z), or NIL."
  (and (stringp text) (>= (length text) 20) (char-equal #\Z (char text (1- (length text))))
       (ignore-errors
        (encode-universal-time (parse-integer text :start 17 :end 19) (parse-integer text :start 14 :end 16)
                               (parse-integer text :start 11 :end 13) (parse-integer text :start 8 :end 10)
                               (parse-integer text :start 5 :end 7) (parse-integer text :start 0 :end 4) 0))))

(defun secret-stand-in-expired-p (secret &optional (now (get-universal-time)))
  "Whether SECRET's stand-in has outlived its +STAND-IN-EXPIRES-ANNOTATION+. One that
can't be read counts as expired: a stand-in fails closed."
  (let ((expires (secret-annotation secret +stand-in-expires-annotation+)))
    (and expires
         (let ((at (parse-utc-time expires)))
           (or (null at) (>= now at))))))

(defun replace-all (text old new)
  "TEXT with every OLD replaced by NEW."
  (with-output-to-string (out)
    (loop with start = 0
          for at = (search old text :start2 start)
          do (write-string text out :start start :end (or at (length text)))
          while at
          do (write-string new out)
             (setf start (+ at (length old))))))

(defun swap-stand-ins (headers swaps)
  "HEADERS, an alist, with each stand-in of SWAPS -- (stand-in credential rule-name)
entries -- replaced by its credential wherever it appears, including inside a Basic
Authorization's decoded user:password. Returns (values headers applied missing): the
names of the rules swapped in, and of those whose stand-in appeared without a credential."
  (let ((applied nil) (missing nil))
    (flet ((swap (text)
             (dolist (swap swaps text)
               (destructuring-bind (stand-in credential name) swap
                 (when (search stand-in text)
                   (if credential
                       (progn (setf text (replace-all text stand-in credential))
                              (pushnew name applied :test #'equal))
                       (pushnew name missing :test #'equal)))))))
      (values (mapcar (lambda (header)
                        (let ((value (cdr header)))
                          (cons (car header)
                                (if (and (> (length value) 6) (string-equal "Basic " value :end2 6))
                                    (let ((decoded (ignore-errors
                                                    (trivial-utf-8:utf-8-bytes-to-string
                                                     (cl-base64:base64-string-to-usb8-array
                                                      (string-trim " " (subseq value 6)))))))
                                      (if (and decoded (some (lambda (swap) (search (first swap) decoded)) swaps))
                                          (concatenate 'string "Basic "
                                                       (cl-base64:usb8-array-to-base64-string
                                                        (trivial-utf-8:string-to-utf-8-bytes (swap decoded))))
                                          (swap value)))
                                    (swap value)))))
                      headers)
              (nreverse applied) (nreverse missing)))))

(defun secret-credential (secret key)
  "The credential SECRET (a Secret object) holds: under KEY, or its only data key. Returns
a string, or NIL when there is no single answer."
  (let* ((data (gethash "data" secret (core-object)))
         (string-data (gethash "stringData" secret (core-object)))
         (keys (remove-duplicates (append (loop for k being the hash-keys of data collect k)
                                          (loop for k being the hash-keys of string-data collect k))
                                  :test #'equal))
         (chosen (or key (and (= 1 (length keys)) (first keys)))))
    (when chosen
      (multiple-value-bind (text present) (gethash chosen string-data)
        (if present
            text
            (let ((encoded (gethash chosen data)))
              (and (stringp encoded)
                   (ignore-errors
                    (trivial-utf-8:utf-8-bytes-to-string (cl-base64:base64-string-to-usb8-array encoded))))))))))

(defun render-injection-value (template credential)
  "TEMPLATE with each {{ .Token }} replaced by CREDENTIAL."
  (cl-ppcre:regex-replace-all "\\{\\{\\s*\\.Token\\s*\\}\\}" template
                              (lambda (match &rest registers) (declare (ignore match registers)) credential)
                              :simple-calls t))

(defun security-profile-secret-names (profiles namespace labels)
  "The names of the Secrets PROFILES that select a Pod in NAMESPACE with LABELS take
credentials from: what that Pod's assignment may carry beyond its own references."
  (let ((pod (make-np-pod :namespace namespace :labels labels)))
    (remove-duplicates
     (loop for profile in profiles
           when (security-profile-selects-pod-p profile pod)
             append (mapcar #'injection-rule-secret-name (security-profile-spec-rules profile)))
     :test #'equal)))
