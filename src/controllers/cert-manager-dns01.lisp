;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; ACME DNS-01 validation for the cert-manager acme issuer, with a Route 53
;;;; solver. DNS-01 proves control of a name by publishing a TXT record at
;;;; _acme-challenge.<name>, so it needs no listener the ACME server can reach
;;;; and is the only way to a wildcard certificate. That suits a cluster whose
;;;; names resolve only inside it, while its zone is hosted publicly.
;;;;
;;;; The issuer presents one TXT record set per record name (a certificate for
;;;; both example.com and *.example.com has two values at one name), waits for
;;;; the provider to report the change on every authoritative server, and only
;;;; then asks the ACME server to look. The record set is deleted when the order
;;;; ends, however it ends.
;;;;
;;;; The provider sits behind generic functions on *CM-ACME-BACKEND*, as the
;;;; ACME server does, so tests drive the whole order without AWS.

(in-package #:gr8s.controllers)

(defgeneric cm-dns01-present (backend solver record values)
  (:documentation "Publish VALUES as the TXT record set RECORD through the resolved SOLVER.
   Returns what CM-DNS01-PROPAGATED-P takes to tell when every authoritative server has it."))
(defgeneric cm-dns01-propagated-p (backend solver change)
  (:documentation "Whether the CHANGE that CM-DNS01-PRESENT returned has reached every authoritative server."))
(defgeneric cm-dns01-cleanup (backend solver record values)
  (:documentation "Delete the TXT record set RECORD holding VALUES."))

;;; ---------------------------------------------------------------------------
;;; What DNS-01 asks for (RFC 8555 8.4).

(defun cm-dns01-record-name (domain)
  "The TXT record that validates DOMAIN: a wildcard is validated at its base name."
  (format nil "_acme-challenge.~A"
          (string-downcase (if (uiop:string-prefix-p "*." domain) (subseq domain 2) domain))))

(defun cm-dns01-txt-value (key-authorization)
  "The record's value: the unpadded base64url SHA-256 of KEY-AUTHORIZATION."
  (let ((encoded (ag-grpc:base64-encode
                  (ironclad:digest-sequence :sha256 (trivial-utf-8:string-to-utf-8-bytes key-authorization)))))
    (map 'string (lambda (char) (case char (#\+ #\-) (#\/ #\_) (t char)))
         (string-right-trim "=" encoded))))

;;; ---------------------------------------------------------------------------
;;; The issuer's solver.

(defun cm-dns01-solver (issuer)
  "ISSUER's first dns01.route53 solver, or NIL; selectors are not implemented."
  (find-if (lambda (solver)
             (let ((dns01 (and (hash-table-p solver) (gethash "dns01" solver))))
               (and (hash-table-p dns01) (hash-table-p (gethash "route53" dns01)))))
           (gethash "solvers" (gethash "acme" (gethash "spec" issuer)) #())))

(defun cm-dns01-secret-value (store namespace reference what)
  "The string a {name, key} Secret REFERENCE in NAMESPACE holds."
  (let* ((name (gethash "name" reference))
         (key (gethash "key" reference))
         (secret (ignore-errors (get-core-resource store "secrets" namespace name)))
         (data (and secret (gethash "data" secret)))
         (encoded (and (hash-table-p data) (stringp key) (gethash key data))))
    (unless (stringp encoded)
      ;; Names the Secret, never what it holds.
      (error "the dns01 solver's ~A is not in Secret ~A/~A under key ~S" what namespace name key))
    (string-trim '(#\Space #\Tab #\Newline #\Return)
                 (trivial-utf-8:utf-8-bytes-to-string (ag-grpc:base64-decode encoded)))))

(defun cm-dns01-resolve-solver (store issuer)
  "ISSUER's dns01 solver with its credentials read: what the CM-DNS01-* functions
   take. An Issuer's Secrets are in its own namespace, a ClusterIssuer's in the
   cluster resource namespace, as its account key is."
  (let* ((route53 (gethash "route53" (gethash "dns01" (or (cm-dns01-solver issuer)
                                                          (error "the issuer has no dns01 solver")))))
         (namespace (cm-issuer-secret-namespace issuer))
         (key-id-reference (gethash "accessKeyIDSecretRef" route53)))
    (list :provider :route53
          :zone (gethash "hostedZoneID" route53)
          :access-key (if (hash-table-p key-id-reference)
                          (cm-dns01-secret-value store namespace key-id-reference "access key ID")
                          (gethash "accessKeyID" route53))
          :secret-key (cm-dns01-secret-value store namespace (gethash "secretAccessKeySecretRef" route53)
                                             "secret access key"))))

;;; ---------------------------------------------------------------------------
;;; AWS Signature Version 4.

(defun aws-hex (octets)
  "OCTETS in lower-case hexadecimal, as the signature's parts are written."
  (ironclad:byte-array-to-hex-string octets))

(defun aws-sha256 (octets)
  "The SHA-256 digest of OCTETS."
  (ironclad:digest-sequence :sha256 octets))

(defun aws-hmac (key text)
  "The HMAC-SHA256 of the string TEXT under KEY, the step the signing key is derived by."
  (let ((mac (ironclad:make-hmac key :sha256)))
    (ironclad:update-hmac mac (trivial-utf-8:string-to-utf-8-bytes text))
    (ironclad:hmac-digest mac)))

(defun aws-timestamp (universal-time)
  "UNIVERSAL-TIME as the ISO 8601 basic form x-amz-date carries."
  (multiple-value-bind (second minute hour day month year) (decode-universal-time universal-time 0)
    (format nil "~4,'0D~2,'0D~2,'0DT~2,'0D~2,'0D~2,'0DZ" year month day hour minute second)))

(defun aws-sigv4-authorization (&key method path (query "") headers payload
                                     service region access-key secret-key timestamp)
  "The Authorization header value that signs a request. HEADERS is an alist of
   the headers to sign, which must include host and x-amz-date; PAYLOAD is the
   body's octets. PATH and QUERY are as sent, already URI-encoded."
  (let* ((signed (sort (mapcar (lambda (header)
                                 (cons (string-downcase (car header))
                                       (string-trim " " (cdr header))))
                               headers)
                       #'string< :key #'car))
         (names (format nil "~{~A~^;~}" (mapcar #'car signed)))
         (canonical (format nil "~A~%~A~%~A~%~{~A:~A~%~}~%~A~%~A"
                            method path query
                            (loop for (name . value) in signed collect name collect value)
                            names (aws-hex (aws-sha256 payload))))
         (date (subseq timestamp 0 8))
         (scope (format nil "~A/~A/~A/aws4_request" date region service))
         (to-sign (format nil "AWS4-HMAC-SHA256~%~A~%~A~%~A" timestamp scope
                          (aws-hex (aws-sha256 (trivial-utf-8:string-to-utf-8-bytes canonical)))))
         (key (reduce #'aws-hmac (list date region service "aws4_request")
                      :initial-value (trivial-utf-8:string-to-utf-8-bytes
                                      (concatenate 'string "AWS4" secret-key)))))
    (format nil "AWS4-HMAC-SHA256 Credential=~A/~A, SignedHeaders=~A, Signature=~A"
            access-key scope names (aws-hex (aws-hmac key to-sign)))))

;;; ---------------------------------------------------------------------------
;;; Route 53.

(defparameter +route53-host+ "route53.amazonaws.com")
(defparameter +route53-region+ "us-east-1"
  "Route 53 is one global service; its requests are signed for this region.")

(defparameter *cm-dns01-transport* 'drakma:http-request
  "The HTTP function under the Route 53 client; tests stand in for AWS.")

(defparameter *cm-dns01-request-deadline* 30
  "Seconds one Route 53 request may take in total.")

(defparameter *cm-dns01-ttl* 60
  "Seconds the challenge record may be cached: short, as it lives for one order.")

(defun route53-check-name (what value pattern)
  "VALUE, which must match PATTERN whole: these go into a URL path or XML as they are."
  (unless (and (stringp value) (cl-ppcre:scan pattern value))
    (error "the dns01 solver's ~A ~S is not valid" what value))
  value)

(defun route53-request (solver method path &optional body)
  "Send a signed request to Route 53; return the response body as a string."
  (let* ((payload (trivial-utf-8:string-to-utf-8-bytes (or body "")))
         (timestamp (aws-timestamp (get-universal-time)))
         (headers `(("host" . ,+route53-host+) ("x-amz-date" . ,timestamp)))
         (authorization (aws-sigv4-authorization
                         :method (string method) :path path :headers headers :payload payload
                         :service "route53" :region +route53-region+ :timestamp timestamp
                         :access-key (getf solver :access-key) :secret-key (getf solver :secret-key))))
    (multiple-value-bind (response status)
        (handler-case
            (sb-sys:with-deadline (:seconds *cm-dns01-request-deadline*)
              (funcall *cm-dns01-transport* (format nil "https://~A~A" +route53-host+ path)
                       :method method :content (and body payload)
                       :content-type (and body "text/xml")
                       :additional-headers `(("x-amz-date" . ,timestamp) ("Authorization" . ,authorization))
                       :verify :required :connection-timeout 15 :redirect nil :force-binary t))
          (sb-sys:deadline-timeout ()
            (error "Route 53 did not answer within ~D seconds" *cm-dns01-request-deadline*)))
      (let ((text (if (stringp response) response (trivial-utf-8:utf-8-bytes-to-string response))))
        (unless (eql status 200)
          (error "Route 53 refused the request: HTTP ~A~@[ ~A~]" status
                 (multiple-value-bind (match groups) (cl-ppcre:scan-to-strings "<Message>([^<]*)</Message>" text)
                   (and match (aref groups 0)))))
        text))))

(defun route53-change-body (action record values)
  "The ChangeResourceRecordSets document that applies ACTION to the TXT record set."
  (route53-check-name "record name" record "^[a-z0-9_.-]+$")
  (dolist (value values) (route53-check-name "record value" value "^[A-Za-z0-9_-]+$"))
  (format nil "<?xml version=\"1.0\" encoding=\"UTF-8\"?>~
               <ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\">~
               <ChangeBatch><Comment>ACME DNS-01 challenge (gr8s cert-manager)</Comment><Changes><Change>~
               <Action>~A</Action><ResourceRecordSet><Name>~A.</Name><Type>TXT</Type><TTL>~D</TTL>~
               <ResourceRecords>~{<ResourceRecord><Value>\"~A\"</Value></ResourceRecord>~}</ResourceRecords>~
               </ResourceRecordSet></Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
          action record *cm-dns01-ttl* values))

(defun route53-change (solver action record values)
  "Apply ACTION to the record set in SOLVER's hosted zone; return the change's ID."
  (let* ((zone (route53-check-name "hostedZoneID" (getf solver :zone) "^[A-Z0-9]+$"))
         (response (route53-request solver :post (format nil "/2013-04-01/hostedzone/~A/rrset/" zone)
                                    (route53-change-body action record values))))
    (multiple-value-bind (match groups) (cl-ppcre:scan-to-strings "<Id>/change/([A-Z0-9]+)</Id>" response)
      (unless match (error "Route 53 accepted the change but named no change ID"))
      (aref groups 0))))

(defmethod cm-dns01-present ((backend (eql :pure-tls)) solver record values)
  ;; UPSERT: whatever an earlier order left at the name is replaced.
  (route53-change solver "UPSERT" record values))

(defmethod cm-dns01-propagated-p ((backend (eql :pure-tls)) solver change)
  (let ((response (route53-request solver :get (format nil "/2013-04-01/change/~A"
                                                      (route53-check-name "change ID" change "^[A-Z0-9]+$")))))
    (and (search "<Status>INSYNC</Status>" response) t)))

(defmethod cm-dns01-cleanup ((backend (eql :pure-tls)) solver record values)
  (route53-change solver "DELETE" record values))
