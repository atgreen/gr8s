;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; The HTTP surface for Kubernetes "core" durable resources: turn a REST
;;;; request into a store mutation and a wire response.
;;;;
;;;; CORE-RESOURCE-ROUTE parses /api/v1/... and /apis/<group>/<version>/... paths
;;;; into (collection namespace name), consulting *STORED-RESOURCE-TYPES* so only
;;;; registered kinds (and their group/version) resolve. DISPATCH-CORE-RESOURCE-
;;;; REQUEST is the verb switch -- list/watch, get, create, replace, patch,
;;;; delete and delete-collection -- validating names and namespaces and honouring
;;;; dryRun. Request bodies arrive as JSON or Kubernetes protobuf; label and field
;;;; selectors compile to predicates (CORE-SELECTOR-PREDICATE); PATCH is served
;;;; for JSON merge, strategic-merge, JSON Patch (RFC 6902) and server-side apply.
;;;; The JSON-pointer and JSON-patch helpers implement RFC 6901 and RFC 6902 over
;;;; the jzon object model (hash-tables and vectors). Admission, storage and the
;;;; schemas live elsewhere; this file is the protocol edge.

(in-package #:gr8s.apiserver)

(defvar *crd-route* nil)

(defun core-resource-route (path)
  "Resolve a durable resource URL to its collection, namespace and name."
  (when *crd-route* (return-from core-resource-route *crd-route*))
  (let* ((parts (uiop:split-string path :separator '(#\/)))
         (version (cond ((equal (subseq parts 0 (min 3 (length parts))) '("" "api" "v1")) "v1")
                        ((and (>= (length parts) 4) (equal (second parts) "apis"))
                         (format nil "~A/~A" (third parts) (fourth parts)))))
         (tail (and version (nthcdr (if (equal version "v1") 3 4) parts))))
    (when tail
      (let* ((namespaced (and (>= (length tail) 3) (equal (first tail) "namespaces")))
             (namespace (and namespaced (second tail)))
             (remaining (if namespaced (cddr tail) tail))
             (type (assoc (first remaining) *stored-resource-types* :test #'equal)))
        (when (and type (or (equal version (third type))
                                  (and (equal "events" (first type)) (equal version "events.k8s.io/v1"))
                                  (and (equal "horizontalpodautoscalers" (first type)) (equal version "autoscaling/v1"))
                                  (and (equal "podcertificaterequests" (first type))
                                       (equal version +pod-certificate-request-beta-version+)))
                   (<= 1 (length remaining) 2)
                   (every (lambda (part) (plusp (length part))) remaining)
                   (or (not namespaced) (fourth type))
                   (or (fourth type) (not namespaced)))
          (list (first type) namespace (second remaining)))))))

(defun core-resource-dry-run-p ()
  "True when the request carries a ?dryRun parameter. Signals a 400 unless its
   value is exactly \"All\" (the only mode supported)."
  (let ((value (hunchentoot:parameter "dryRun")))
    (when (and value (not (string= value "All")))
      (core-resource-error 400 "BadRequest" "dryRun must be All"))
    (not (null value))))

(defun core-resource-request-object (expected-kind)
  "Decode the request body into a resource object for EXPECTED-KIND. Accepts
   Kubernetes protobuf and JSON (an empty content type is treated as JSON);
   CRD/CSR bodies and CRD views parse through the CRD reader, other JSON gets
   typed field validation. Signals a 415 for any other content type."
  (when (and *crd-view-definition* (not (equal expected-kind "DeleteOptions"))) (return-from core-resource-request-object (crd-read-json)))
  (let ((content-type (request-media-type)))
    (cond
      ((string= content-type "application/vnd.kubernetes.protobuf")
       (decode-core-resource-protobuf (hunchentoot:raw-post-data :force-binary t) expected-kind
                                      (if (equal expected-kind "Scale") "autoscaling/v1"
                                          (when (member expected-kind '("Event" "DeleteOptions" "PodCertificateRequest") :test #'equal)
                                            *core-resource-view-version*))))
      ((member content-type '("" "application/json") :test #'string=)
       (let ((text (hunchentoot:raw-post-data :force-text t)))
         (if (member expected-kind '("CustomResourceDefinition" "CertificateSigningRequest") :test #'equal)
             (require-object (crd-parse-json-content text) "request")
             (apply-typed-field-validation
              (require-object (com.inuoe.jzon:parse text :max-string-length (* 2 1024 1024)) "request")
              text expected-kind))))
      (t (core-resource-error 415 "UnsupportedMediaType" "Supported resource request formats are JSON and Kubernetes protobuf")))))

(defun core-selector-terms (selector)
  "Split a label/field SELECTOR into its comma-separated terms, ignoring commas
   inside parentheses (set-based value lists). Each term is whitespace-trimmed.
   Signals a 400 on unbalanced parentheses."
  (let ((depth 0) (start 0) (terms nil))
    (loop for character across selector for position from 0
          do (case character
               (#\( (incf depth))
               (#\) (decf depth))
               (#\, (when (zerop depth)
                       (push (string-trim " " (subseq selector start position)) terms)
                       (setf start (1+ position)))))
             (when (minusp depth) (core-resource-error 400 "BadRequest" "Invalid selector")))
    (unless (zerop depth) (core-resource-error 400 "BadRequest" "Invalid selector"))
    (push (string-trim " " (subseq selector start)) terms)
    (nreverse terms)))

(defparameter +core-selector-field-renames+
  '(("Pod" "spec.hostNetwork" "spec.hostNetwork" "false")
    ("Node" "spec.unschedulable" "spec.unschedulable" "false")
    ("Job" "status.successful" "status.succeeded" "0")
    ("ReplicaSet" "status.replicas" "status.replicas" "0")
    ("ReplicationController" "status.replicas" "status.replicas" "0"))
  "(kind selector-path object-path default) for selectable fields upstream reads from
   a typed field: a bool or int32 that reads false or 0 when the JSON omits it, and a
   Job's status.successful, which upstream's ToSelectableFields reads from
   status.succeeded.")

(defun core-selector-field-value (object path &optional renamed)
  "Read a supported scalar field path using Kubernetes selector string values.
   RENAMED is true when PATH is already a +core-selector-field-renames+ object path."
  (let ((rename (and (not renamed)
                     (find-if (lambda (entry)
                                (and (equal path (second entry)) (equal (gethash "kind" object) (first entry))))
                              +core-selector-field-renames+))))
    (when rename
      (let ((value (core-selector-field-value object (third rename) t)))
        (return-from core-selector-field-value (if (equal value "") (fourth rename) value)))))
  (when (equal "Event" (gethash "kind" object))
    (cond ((equal path "source")
           (return-from core-selector-field-value
             (or (let ((component (gethash "component" (gethash "source" object))))
                   (and component (plusp (length component)) component))
                 (gethash "reportingComponent" object ""))))
          ((equal path "reportingController") (setf path "reportingComponent"))
          ((uiop:string-prefix-p "regarding." path)
           (setf path (concatenate 'string "involvedObject." (subseq path 10))))))
  (let ((value object))
    (dolist (key (uiop:split-string path :separator '(#\.)))
      (unless (hash-table-p value) (return-from core-selector-field-value ""))
      (multiple-value-bind (next present) (gethash key value)
        (unless present (return-from core-selector-field-value ""))
        (setf value next)))
    (cond ((stringp value) value) ((eq value t) "true") ((null value) "false")
          ((eq value 'null) "") ((numberp value) (write-to-string value)) (t ""))))

(defun core-label-selector-tokens (term)
  "Lex label selector TERM as upstream's labels lexer does: an identifier runs until
   whitespace or one of !=<>(), and the operators are !, =, ==, !=, <, >, (, ) and the
   comma. Return identifiers as strings and operators as keywords, so `env in(a,b)`
   lexes the same as `env in (a, b)`."
  (let ((tokens nil) (index 0) (end (length term)))
    (flet ((separator-p (character)
             (or (find character "!=<>(),") (member character '(#\Space #\Tab #\Return #\Newline)))))
      (loop
        (loop while (and (< index end) (member (char term index) '(#\Space #\Tab #\Return #\Newline)))
              do (incf index))
        (when (>= index end) (return (nreverse tokens)))
        (let ((character (char term index)))
          (if (find character "!=<>(),")
              (let ((double (and (find character "!=") (< (1+ index) end) (char= #\= (char term (1+ index))))))
                (push (if double
                          (if (char= character #\!) :not-equal :equal)
                          (ecase character
                            (#\! :bang) (#\= :equal) (#\< :lt) (#\> :gt)
                            (#\( :open) (#\) :close) (#\, :comma)))
                      tokens)
                (incf index (if double 2 1)))
              (let ((stop (or (position-if #'separator-p term :start index) end)))
                (push (subseq term index stop) tokens)
                (setf index stop))))))))

(defun core-label-selector-term (term)
  "Parse one label selector TERM as upstream's k8s.io/apimachinery labels parser does,
   returning (values KEY OPERATION VALUES). OPERATION is :present, :absent, :equal,
   :not-equal, :in, :not-in, :gt or :lt; VALUES is a list of strings, or the integer
   bound for :gt and :lt. Signals a 400 on a malformed term."
  (let ((tokens (core-label-selector-tokens term)))
    (flet ((invalid () (core-resource-error 400 "BadRequest" "Unsupported selector ~S" term)))
      (when (eq :bang (first tokens))
        (unless (and (stringp (second tokens)) (null (cddr tokens))) (invalid))
        (return-from core-label-selector-term (values (second tokens) :absent nil)))
      (let ((key (pop tokens)) (operator (pop tokens)))
        (unless (stringp key) (invalid))
        (cond ((null operator) (values key :present nil))
              ((member operator '(:equal :not-equal))
               ;; One value, or none: `key=` selects the empty value.
               (unless (or (null tokens) (and (stringp (first tokens)) (null (rest tokens)))) (invalid))
               (values key operator (list (or (first tokens) ""))))
              ((member operator '(:gt :lt))
               (let* ((text (first tokens))
                      (bound (and (stringp text) (null (rest tokens))
                                  (ignore-errors (parse-integer text)))))
                 (unless bound
                   (core-resource-error 400 "BadRequest" "for 'Gt', 'Lt' operators, the value must be an integer"))
                 (values key operator bound)))
              ((member operator '("in" "notin") :test #'equal)
               (unless (and (eq :open (first tokens)) (eq :close (car (last tokens)))
                            (notany (lambda (token) (member token '(:open :close)))
                                    (butlast (rest tokens))))
                 (core-resource-error 400 "BadRequest" "Invalid set selector"))
               ;; The comma-separated identifiers inside the parentheses; an empty one is "".
               (let ((values nil) (current nil))
                 (dolist (token (append (butlast (rest tokens)) (list :comma)))
                   (cond ((eq token :comma) (push (or current "") values) (setf current nil))
                         ((and (stringp token) (null current)) (setf current token))
                         (t (invalid))))
                 (values key (if (equal operator "in") :in :not-in) (nreverse values))))
              (t (invalid)))))))

(defun core-field-selector-term (term)
  "Parse one field selector TERM, returning (values KEY OPERATION VALUES) as
   CORE-LABEL-SELECTOR-TERM does; the caller accepts only :equal and :not-equal."
  (let* ((not-in (search " notin " term)) (in (search " in " term))
         (not-equal (search "!=" term)) (equal-sign (position #\= term))
         (set-position (or not-in in))
         (key (string-trim " " (cond (set-position (subseq term 0 set-position))
                                     (not-equal (subseq term 0 not-equal))
                                     (equal-sign (subseq term 0 equal-sign))
                                     ((and (plusp (length term)) (char= #\! (char term 0))) (subseq term 1))
                                     (t term))))
         (operation (cond (set-position :in) (not-equal :not-equal)
                          (equal-sign :equal) (t :present)))
         (values (when (and (not set-position) (or not-equal equal-sign))
                   (list (subseq term (+ (or not-equal equal-sign)
                                         (if (or not-equal (search "==" term)) 2 1)))))))
    (values key operation values)))

(defun core-selector-predicate (selector &key fields (field-paths '("metadata.name" "metadata.namespace")))
  "Compile a label SELECTOR (or, with FIELDS true, a field selector over
   FIELD-PATHS) into a predicate of one object that is true when every term
   matches. A label selector takes upstream's grammar: =, ==, !=, set-based
   in/notin, presence/absence and the integer comparisons > and <. A field
   selector allows only =/!= on the whitelisted FIELD-PATHS. Signals a 400 on an
   empty key or an unsupported term or operator. A NIL or empty selector yields a
   predicate that is always true."
  (let ((predicates nil))
    (unless (or (null selector) (string= "" selector))
      (dolist (term (core-selector-terms selector))
        (multiple-value-bind (key operation values)
            (if fields (core-field-selector-term term) (core-label-selector-term term))
          (when (or (zerop (length key))
                    (and fields (or (not (member key field-paths :test #'string=))
                                    (not (member operation '(:equal :not-equal))))))
            (core-resource-error 400 "BadRequest" "Unsupported selector ~S" term))
          (push (let ((key key) (operation operation) (values values))
                  (lambda (object)
                    (let* ((metadata (gethash "metadata" object))
                           (labels (gethash "labels" metadata))
                           (value (if fields
                                      (core-selector-field-value object key)
                                      (and labels (gethash key labels)))))
                      (case operation
                        ((:equal :in) (and value (member value values :test #'string=)))
                        ((:not-equal :not-in) (not (and value (member value values :test #'string=))))
                        (:present (not (null value)))
                        (:absent (null value))
                        ;; Upstream compares a label that parses as a 64-bit integer; any other never matches.
                        ((:gt :lt)
                         (let ((number (and (stringp value) (every (lambda (c) (or (digit-char-p c) (find c "+-"))) value)
                                            (ignore-errors (parse-integer value)))))
                           (and number (if (eq operation :gt) (> number values) (< number values)))))))))
                predicates))))
    (lambda (object) (every (lambda (predicate) (funcall predicate object)) predicates))))

(defun core-resource-list-response (store resource namespace)
  "Serve revision-consistent durable lists and mutation-backed watch streams."
  (if (true-parameter-p (hunchentoot:parameter "watch"))
      (podtemplate-watch-response store namespace resource)
      (let* ((text (hunchentoot:parameter "limit"))
             (limit (when text (ignore-errors (parse-integer text :junk-allowed nil)))))
        (when (and text (null limit)) (core-resource-error 400 "BadRequest" "Invalid limit"))
        (multiple-value-bind (page code)
            (template-list-page store namespace (or (hunchentoot:parameter "labelSelector") "")
                                (or (hunchentoot:parameter "fieldSelector") "")
                                :resource resource :limit limit :continuation (hunchentoot:parameter "continue")
                                :resource-version (hunchentoot:parameter "resourceVersion")
                                :match (hunchentoot:parameter "resourceVersionMatch"))
          (when (hash-table-p page)
            (setf (gethash "items" page) (gr8-user-visible-items store resource (gethash "items" page))))
          (json-response page code)))))

(defun gr8-user-visible-items (store resource items)
  "ITEMS without those the request's gr8 user may not read (podster-g4nm.25)."
  (if (vectorp items)
      (remove-if-not (lambda (object)
                       (gr8s.resources::gr8-user-may-see-p store resource object *authenticated-api-identity*))
                     items)
      items))

(defun core-json-pointer (path)
  "Parse an RFC 6901 JSON Pointer PATH into a list of decoded reference tokens
   (~1 -> /, ~0 -> ~). The empty pointer yields NIL (the whole document).
   Signals a 400 when PATH is not a string, lacks a leading \"/\", or has a bad
   escape."
  (unless (and (stringp path) (or (zerop (length path)) (char= #\/ (char path 0))))
    (core-resource-error 400 "BadRequest" "Invalid JSON patch path"))
  (unless (zerop (length path))
    (mapcar (lambda (part)
              (with-output-to-string (out)
                (loop for position from 0 below (length part)
                      for character = (char part position)
                      do (if (char= character #\~)
                             (progn
                               (incf position)
                               (unless (and (< position (length part)) (find (char part position) "01"))
                                 (core-resource-error 400 "BadRequest" "Invalid JSON pointer escape"))
                               (write-char (if (char= (char part position) #\0) #\~ #\/) out))
                             (write-char character out)))))
            (uiop:split-string (subseq path 1) :separator '(#\/)))))

(defun core-json-array-index (part size &key add)
  "Parse PART as an index into an array of SIZE: a canonical non-negative integer
   (no leading zeros), or \"-\" meaning the end position when ADD is true. The
   valid range is 0..SIZE for an add and 0..SIZE-1 otherwise. Signals a 422 when
   PART is not a valid in-range index."
  (let ((index (if (and add (string= part "-")) size
                   (and (plusp (length part))
                        (or (string= part "0") (not (char= #\0 (char part 0))))
                        (every #'digit-char-p part) (parse-integer part)))))
    (unless (and index (<= 0 index) (if add (<= index size) (< index size)))
      (core-resource-error 422 "Invalid" "JSON patch array index is out of range"))
    index))

(defun core-json-at (object path)
  "Follow pointer PATH (a token list) into OBJECT and return the value there,
   descending hash-tables by key and vectors by index. Signals a 422 when any
   step is missing or lands on a non-container."
  (dolist (part path object)
    (setf object
          (cond ((hash-table-p object)
                 (multiple-value-bind (value present) (gethash part object)
                   (unless present (core-resource-error 422 "Invalid" "JSON patch path does not exist")) value))
                ((and (vectorp object) (not (stringp object)))
                 (aref object (core-json-array-index part (length object))))
                (t (core-resource-error 422 "Invalid" "JSON patch path does not exist"))))))

(defun core-json-write (object path value operation)
  "Return OBJECT with VALUE applied at pointer PATH under OPERATION (:add,
   :replace or :remove). Hash-tables are mutated in place; vectors return a fresh
   vector (:add inserts, :remove drops, :replace overwrites). An empty PATH
   targets the whole document, returning VALUE, or 'NULL for :remove. Signals a
   422 when the parent is missing or a :remove target does not exist. Object
   :replace may create a member, matching Kubernetes' json-patch.v4 behavior;
   array replacement still requires an existing index."
  (if (null path)
      (if (eq operation :remove) 'null value)
      (let ((part (first path)))
        (cond
          ((cdr path)
           (let ((child (core-json-at object (list part))))
             (core-json-write object (list part)
                              (core-json-write child (cdr path) value operation) :replace)))
          ((hash-table-p object)
           (unless (or (member operation '(:add :replace)) (nth-value 1 (gethash part object)))
             (core-resource-error 422 "Invalid" "JSON patch path does not exist"))
           (if (eq operation :remove) (remhash part object) (setf (gethash part object) value)) object)
          ((and (vectorp object) (not (stringp object)))
           (let ((index (core-json-array-index part (length object) :add (eq operation :add))))
             (case operation
               (:replace (setf (aref object index) value) object)
               (:add (concatenate 'vector (subseq object 0 index) (vector value) (subseq object index)))
               (:remove (concatenate 'vector (subseq object 0 index) (subseq object (1+ index)))))))
          (t (core-resource-error 422 "Invalid" "JSON patch parent does not exist"))))))

(defun core-json-equal-p (left right)
  "Deep structural equality of two jzon values: hash-tables by matching keys and
   values, vectors elementwise, strings by EQUAL, numbers by =, else EQL. Used
   by the JSON Patch \"test\" operation."
  (cond
    ((and (hash-table-p left) (hash-table-p right))
     (and (= (hash-table-count left) (hash-table-count right))
          (loop for key being the hash-keys of left using (hash-value value)
                always (and (nth-value 1 (gethash key right))
                            (core-json-equal-p value (gethash key right))))))
    ((or (stringp left) (stringp right)) (equal left right))
    ((and (vectorp left) (vectorp right))
     (and (= (length left) (length right)) (every #'core-json-equal-p left right)))
    ((and (numberp left) (numberp right)) (= left right))
    (t (eql left right))))

(defparameter +json-patch-max-operations+ 10000
  "The most operations a JSON Patch may have, as in Kubernetes (podster-wdky).")

(defun apply-core-json-patch (object patch)
  "Apply an RFC 6902 JSON Patch (a JSON array) to OBJECT and return the result.
   Supports test, add, replace, remove, copy and move; \"test\" signals a 409 on
   mismatch, and a move into its own descendant is a 422. Signals a 400 when the
   patch is not an array, an operation lacks a required value, or the op is
   unsupported."
  (unless (and (vectorp patch) (not (stringp patch)))
    (core-resource-error 400 "BadRequest" "JSON patch must be an array"))
  ;; Each copy can double the object, so what copies add, like the operations, is
  ;; bounded as Kubernetes bounds them: by the request body limit (podster-wdky).
  (when (> (length patch) +json-patch-max-operations+)
    (core-resource-error 413 "RequestEntityTooLarge" "The allowed maximum operations in a JSON patch is ~D, got ~D"
                         +json-patch-max-operations+ (length patch)))
  (loop with copied = 0
        for operation across patch
        do (require-object operation "JSON patch operation")
           (let* ((op (gethash "op" operation))
                  (path (core-json-pointer (gethash "path" operation))))
             (cond
               ((equal op "test")
                (unless (nth-value 1 (gethash "value" operation))
                  (core-resource-error 400 "BadRequest" "JSON patch test requires value"))
                ;; json-patch.v4, used by Kubernetes, treats an absent object
                ;; member as null for test. Controllers use this to install a
                ;; first finalizer atomically. Missing parents still fail.
                (let* ((parent (and path (core-json-at object (butlast path))))
                       (actual (if (hash-table-p parent)
                                   (gethash (car (last path)) parent 'null)
                                   (core-json-at object path))))
                  (unless (core-json-equal-p actual (gethash "value" operation))
                    ;; Upstream answers a failed test 422, not 409: retrying on conflict would never pass it.
                    (core-resource-error 422 "Invalid" "JSON patch test failed"))))
               ((member op '("add" "replace" "remove") :test #'equal)
                (unless (or (equal op "remove") (nth-value 1 (gethash "value" operation)))
                  (core-resource-error 400 "BadRequest" "JSON patch operation requires value"))
                (setf object (core-json-write object path (gethash "value" operation)
                                              (cond ((equal op "add") :add) ((equal op "replace") :replace) (t :remove)))))
               ((member op '("copy" "move") :test #'equal)
                (let* ((from (core-json-pointer (gethash "from" operation)))
                       (value (copy-core-object (core-json-at object from))))
                  (when (equal op "copy")
                    (incf copied (length (gr8s.resources:stringify-to-utf-8-bytes value)))
                    (when (> copied +max-request-body-bytes+)
                      (core-resource-error 422 "Invalid" "JSON patch copies add more than ~D octets"
                                           +max-request-body-bytes+)))
                  (when (and (equal op "move") (> (length path) (length from))
                             (equal from (subseq path 0 (length from))))
                    (core-resource-error 422 "Invalid" "Cannot move a value into its own descendant"))
                  (when (equal op "move") (setf object (core-json-write object from nil :remove)))
                  (setf object (core-json-write object path value :add))))
               (t (core-resource-error 400 "BadRequest" "Unsupported JSON patch operation"))))
        finally (return object)))

(defun core-resource-patch-response (store resource namespace name dry-run)
  "Serve a PATCH on RESOURCE/NAMESPACE/NAME: dispatch by Content-Type to
   server-side apply, JSON Patch, strategic-merge or JSON merge, run the result
   through admitted update (honouring DRY-RUN), and return the stored object as a
   JSON response. Signals a 415 for any other patch media type."
  (let* ((content-type (request-media-type))
         (patch nil))
    (when (string= content-type "application/apply-patch+yaml")
      (return-from core-resource-patch-response (apply-patch-response store resource namespace name dry-run)))
    (unless (member content-type '("application/merge-patch+json" "application/strategic-merge-patch+json"
                                   "application/json-patch+json") :test #'string=)
      (core-resource-error 415 "UnsupportedMediaType" "Supported patch types are JSON merge, strategic merge, JSON patch and apply"))
    (setf patch (if (or (equal resource "customresourcedefinitions") (custom-resource-key-p resource))
                    (crd-parse-json-content (hunchentoot:raw-post-data :force-text t))
                    (com.inuoe.jzon:parse (hunchentoot:raw-post-data :force-binary t) :max-string-length (* 2 1024 1024))))
    (json-response
     (admitted-update-core-resource
      store resource namespace name
      (lambda (old)
        (patch-field-validation resource
         (if (string= content-type "application/json-patch+json")
            (apply-core-json-patch old patch)
            (if (and (or (csr-resource-p resource) (storage-resource-p resource) (endpointslice-resource-p resource)
                         (budget-resource-p resource)
                         (policy-resource-p resource) (typed-api-resource-p resource) (networking-resource-p resource)
                         (member resource '("podtemplates" "services" "deployments" "replicasets" "replicationcontrollers" "daemonsets" "statefulsets" "controllerrevisions") :test #'equal))
                     (equal content-type "application/strategic-merge-patch+json"))
                (template-strategic-merge old (require-object patch "patch")
                  (template-schema (cond ((csr-resource-p resource) *csr-schema-name*)
                                         ((storage-resource-p resource) (storage-resource-schema-name resource))
                                         ((policy-resource-p resource) (policy-resource-schema-name resource))
                                         ((typed-api-resource-p resource) (typed-api-schema-name resource))
                                         ((networking-resource-p resource) (networking-resource-schema-name resource))
                                         ((endpointslice-resource-p resource) "io.k8s.api.discovery.v1.EndpointSlice")
                                         ((budget-resource-p resource) "io.k8s.api.policy.v1.PodDisruptionBudget")
                                         ((equal resource "podtemplates") "io.k8s.api.core.v1.PodTemplate")
                                         ((equal resource "services") "io.k8s.api.core.v1.Service")
                                         (t (workload-schema-name resource "")))))
                (let ((schema (and (equal content-type "application/strategic-merge-patch+json")
                                   (builtin-strategic-merge-schema resource))))
                  (if schema
                      (template-strategic-merge old (require-object patch "patch") schema)
                      (merge-json-object old (require-object patch "patch"))))))))
      :dry-run dry-run))))

(defun patch-field-validation (resource object)
  "Apply fieldValidation to OBJECT, a built-in RESOURCE patched by this request, as upstream does
for patches (KEP-2885): fields its typed definition doesn't declare, at any depth, and duplicate
keys in the patch body, refused under Strict with 400, warned about under Warn, and dropped
silently under Ignore. A custom resource's patch is checked by its own schema elsewhere."
  (if (or (equal resource "customresourcedefinitions") (custom-resource-key-p resource)
          (not (hash-table-p object)))
      object
      (apply-typed-field-validation object (hunchentoot:raw-post-data :force-text t)
                                    (core-resource-kind resource))))

(defun builtin-strategic-merge-schema (resource)
  "Return the pinned definition of built-in RESOURCE, by which a strategic merge patch merges
its lists, or NIL for one without (a custom resource takes a JSON merge). Upstream merges every
built-in kind's lists by their merge keys: patching a CronJob's or a webhook configuration's as
JSON merge replaced each list whole, dropping its other entries' fields."
  (unless (or (equal resource "customresourcedefinitions") (custom-resource-key-p resource))
    (let ((type (find resource gr8s.resources::*stored-resource-types* :key #'first :test #'equal)))
      (when type
        (let* ((api-version (third type)) (slash (position #\/ api-version))
               (group (if slash (subseq api-version 0 slash) "core"))
               (version (if slash (subseq api-version (1+ slash)) api-version))
               (name (format nil "io.k8s.api.~A.~A.~A"
                             (subseq group 0 (or (position #\. group) (length group))) version (second type))))
          (ignore-errors (gr8s.resources::template-schema name)))))))

(defun invalid-message-field (message)
  "Return the field path MESSAGE starts with, such as metadata.generateName in
   \"metadata.generateName is invalid\", or NIL when it starts with none."
  (let* ((end (or (position-if (lambda (character) (member character '(#\Space #\:))) message)
                  (length message)))
         (word (subseq message 0 end)))
    (when (and (plusp (length word)) (lower-case-p (char word 0)) (find #\. word)
               (every (lambda (character) (or (alphanumericp character) (find character ".[]-_/"))) word)
               (not (char= #\. (char word (1- (length word))))))
      word)))

(defun invalid-error-with-details (condition kind group name)
  "Return CONDITION, a 422 Invalid without details, anew as upstream's NewInvalid words it:
   `Deployment.apps \"bad\" is invalid: <message>`, with details naming the object (its
   Kind, as upstream's Invalid does) and one FieldValueInvalid cause carrying the
   original message and, when it starts with one, the field. A message that already
   says \"... is invalid: \" is kept, and its cause is what follows."
  (let* ((message (kubernetes-error-message condition))
         (prefix (format nil "~A ~S is invalid: " (gr8s.model:qualified-resource-name kind group) (or name "")))
         ;; A validator that already names the object, as CRD rules do, keeps its wording.
         (marker (search " is invalid: " message))
         (body (if marker (subseq message (+ marker (length " is invalid: "))) message))
         (cause (core-object "reason" "FieldValueInvalid" "message" body))
         (field (invalid-message-field body))
         (details (gr8s.model:resource-status-details kind group name)))
    (when field (setf (gethash "field" cause) field))
    (setf (gethash "causes" details) (vector cause))
    (make-condition 'kubernetes-error :status-code 422 :reason "Invalid"
                                      :message (if marker message (concatenate 'string prefix body))
                                      :details details)))

(defun call-with-invalid-details (resource name thunk)
  "Call THUNK, giving a 422 Invalid it signals without details upstream's message and
   details for NAME (a function returning the object's name) in RESOURCE. Most
   validators signal a bare message; this is the one place that names the object.
   Admission denials, which upstream words its own way, pass unchanged."
  (multiple-value-bind (kind group)
      (ignore-errors (values (core-resource-kind resource)
                             (nth-value 1 (gr8s.resources::core-resource-group-resource resource))))
    (if (null kind)
        (funcall thunk)
        (handler-bind ((kubernetes-error
                         (lambda (condition)
                           (let ((message (kubernetes-error-message condition)))
                             (when (and (eql 422 (kubernetes-error-status-code condition))
                                        (equal "Invalid" (kubernetes-error-reason condition))
                                        (null (kubernetes-error-details condition))
                                        (stringp message)
                                        (not (uiop:string-prefix-p "admission webhook " message))
                                        (not (search " is forbidden: " message)))
                               (error (invalid-error-with-details condition kind group (funcall name))))))))
          (funcall thunk)))))

(defparameter +create-on-update-resources+
  '("roles" "clusterroles" "rolebindings" "clusterrolebindings" "serviceaccounts" "services"
    "endpoints" "endpointslices" "limitranges" "leases" "events")
  "Collections whose upstream update strategy answers true to AllowCreateOnUpdate: a PUT to
   an object that doesn't exist creates it. Every other kind answers 404.")

(defun core-resource-put-creates-p (store resource namespace name)
  "Return whether a PUT of NAME should create it: RESOURCE allows create on update and
   nothing by that name exists."
  (and (member resource +create-on-update-resources+ :test #'equal)
       (handler-case (progn (get-core-resource store resource namespace name) nil)
         (kubernetes-error (condition)
           (if (eql 404 (kubernetes-error-status-code condition)) t (error condition))))))

(defun core-resource-put-create (store resource namespace name replacement path dry-run)
  "Create REPLACEMENT, PUT to missing NAME, as upstream's Store.Update does for a kind that
   allows create on update, and answer 201. As upstream does, the body's name must match
   the URL's, the caller needs create permission as well as update, and a resourceVersion
   the client sent is not kept."
  (let ((metadata (or (gethash "metadata" replacement)
                      (setf (gethash "metadata" replacement) (core-object)))))
    (unless (hash-table-p metadata) (core-resource-error 400 "BadRequest" "metadata must be an object"))
    (let ((body-name (gethash "name" metadata)))
      (cond ((member body-name '(nil null "") :test #'equal) (setf (gethash "name" metadata) name))
            ((not (equal body-name name))
             (core-resource-error 400 "BadRequest" "the name of the object (~A) does not match the name on the URL (~A)"
                                  body-name name))))
    (remhash "resourceVersion" metadata)
    (when *authenticated-api-identity*
      (multiple-value-bind (plural group) (gr8s.resources::core-resource-group-resource resource)
        (unless (service-account-authorized-p store *authenticated-api-identity* "create" group plural name namespace path)
          (forbidden-request-error (api-identity-username *authenticated-api-identity*)
                                   "create" group plural name namespace path))))
    (json-response
     (complete-created-bootstrap-resource
      store resource (admitted-create-core-resource store resource replacement namespace :dry-run dry-run) dry-run)
     201)))

(defun dispatch-core-resource-request (store path method)
  "Route and serve one core-resource request. Resolves PATH to (resource
   namespace name), validates the namespace and name for the resource kind,
   binds the per-request actor, apply manager, view version and dryRun, then
   dispatches METHOD: list or watch, get, create (201), replace, patch, delete
   and delete-collection. Signals a 400 for an invalid namespace or name and a
   405 for an unsupported method on the endpoint."
  (destructuring-bind (resource namespace name) (core-resource-route path)
    (when (and namespace (not (dns-label-p namespace)))
      (core-resource-error 400 "BadRequest" "Invalid request namespace"))
    (when (and name (not (cond ((csr-resource-p resource) (csr-path-name-p name))
                               ((rbac-resource-p resource) (path-segment-name-p name))
                               ;; A signer-linked ClusterTrustBundle is named
                               ;; <signerName with the final / as :>:<suffix>
                               ;; (KEP-3257), so its name carries colons.
                               ((equal resource "clustertrustbundles") (path-segment-name-p name))
                               ((equal resource "ipaddresses") (networking-canonical-ip-p name))
                               (t (dns-subdomain-p name)))))
      (core-resource-error 400 "BadRequest" "Invalid request name"))
    (let ((*csr-request-actor* (if (csr-resource-p resource) (csr-http-request-actor store) (core-object)))
          (*apply-update-manager* (and (member method '(:post :put :patch)) (list (apply-default-manager) nil)))
          (*core-resource-view-version* (cond ((and (equal resource "events") (uiop:string-prefix-p "/apis/" path)) "events.k8s.io/v1")
                                              ((uiop:string-prefix-p "/apis/autoscaling/v1/" path) "autoscaling/v1")
                                              ((equal resource "podcertificaterequests") (pod-certificate-request-path-version path))
                                              (t (core-resource-api-version resource))))
          (dry-run (core-resource-dry-run-p))
          (writable-scope (or namespace (not (core-resource-namespaced-p resource)))))
      (cond
        ((and (eq method :get) (null name)) (core-resource-list-response store resource namespace))
        ((and writable-scope name (eq method :get))
         (let ((object (get-core-resource store resource namespace name)))
           (unless (gr8s.resources::gr8-user-may-see-p store resource object *authenticated-api-identity*)
             (gr8s.resources::core-resource-not-found resource name))
           (json-response object)))
        ((and writable-scope (null name) (eq method :post))
         (let ((input nil))
           (call-with-invalid-details
            resource (lambda () (let ((metadata (and (hash-table-p input) (gethash "metadata" input))))
                                  (and (hash-table-p metadata) (stringp (gethash "name" metadata)) (gethash "name" metadata))))
            (lambda ()
              (setf input (core-resource-request-object (core-resource-kind resource)))
              (json-response
               (complete-created-bootstrap-resource
                store resource (admitted-create-core-resource store resource input namespace :dry-run dry-run) dry-run)
               201)))))
        ((and writable-scope name (eq method :put))
         (call-with-invalid-details
          resource (lambda () name)
          (lambda ()
            (let ((replacement (core-resource-request-object (core-resource-kind resource))))
              (flet ((update ()
                       (json-response (admitted-update-core-resource store resource namespace name
                                                                    (lambda (old) (declare (ignore old)) replacement)
                                                                    :dry-run dry-run))))
                (if (core-resource-put-creates-p store resource namespace name)
                    ;; Another writer may create it first; the PUT then updates what it made.
                    (handler-case (core-resource-put-create store resource namespace name replacement path dry-run)
                      (kubernetes-error (condition)
                        (if (equal "AlreadyExists" (kubernetes-error-reason condition)) (update) (error condition))))
                    (update)))))))
        ((and writable-scope name (eq method :patch))
         (call-with-invalid-details resource (lambda () name)
                                    (lambda () (core-resource-patch-response store resource namespace name dry-run))))
        ((and writable-scope (null name)
              (core-resource-delete-collection-p resource)
              (eq method :delete))
         (let* ((body (hunchentoot:raw-post-data :force-binary t))
                (options (when (and body (plusp (length body))) (core-resource-request-object "DeleteOptions")))
                (preview (gethash "dryRun" (or options (core-object)))))
           (when (and preview (not (equalp preview #("All")))) (core-resource-error 400 "BadRequest" "Invalid dryRun"))
           (when (gethash "preconditions" (or options (core-object)))
             (core-resource-error 400 "BadRequest" "DeleteCollection does not support preconditions"))
           (admit-core-delete-collection store resource namespace options (or dry-run preview))
           (cond ((equal resource "customresourcedefinitions")
                  (delete-crd-definition-collection store (or (hunchentoot:parameter "labelSelector") "")
                                                     (or (hunchentoot:parameter "fieldSelector") "") (or dry-run preview)))
                 ((csr-resource-p resource)
                  (delete-csr-collection store (or (hunchentoot:parameter "labelSelector") "") (or (hunchentoot:parameter "fieldSelector") "") :dry-run (or dry-run preview)))
                 ((or (workload-resource-p resource) (batch-resource-p resource))
                  (delete-workload-collection store resource namespace options (or dry-run preview)))
                 ((or (storage-resource-p resource) (endpointslice-resource-p resource) (policy-resource-p resource)
                      (typed-api-resource-p resource)
                      (networking-resource-p resource) (member resource '("services" "networkpolicies") :test #'equal))
                  (delete-storage-collection store resource namespace (or (hunchentoot:parameter "labelSelector") "")
                                             (or (hunchentoot:parameter "fieldSelector") "") :dry-run (or dry-run preview)))
                 (t (delete-template-collection store namespace (or (hunchentoot:parameter "labelSelector") "")
                                                (or (hunchentoot:parameter "fieldSelector") "") :dry-run (or dry-run preview) :resource resource)))
           (status-response "Success" "Deleted" "Resource collection deleted" 200)))
        ((and writable-scope name (eq method :delete))
         (let* ((body (hunchentoot:raw-post-data :force-binary t))
                (options (if (and body (plusp (length body))) (core-resource-request-object "DeleteOptions")
                             (make-hash-table :test #'equal)))
                (preconditions (gethash "preconditions" options))
                (body-dry-run (gethash "dryRun" options)))
           (when body-dry-run
             (unless (and (vectorp body-dry-run) (not (stringp body-dry-run))
                          (every (lambda (value) (equal value "All")) body-dry-run))
               (core-resource-error 400 "BadRequest" "DeleteOptions.dryRun must contain only All")))
           (when preconditions (require-object preconditions "preconditions"))
           (admit-core-delete store resource namespace name options (or dry-run (and body-dry-run (plusp (length body-dry-run)))))
           (if (or (workload-resource-p resource) (batch-resource-p resource)
                   (core-deletion-held-p store resource namespace name (workload-deletion-policy options resource)))
               (delete-workload-resource store resource namespace name :dry-run (or dry-run (and body-dry-run (plusp (length body-dry-run))))
                    :uid (and preconditions (gethash "uid" preconditions))
                    :resource-version (and preconditions (gethash "resourceVersion" preconditions))
                    :policy (workload-deletion-policy options resource))
               (delete-core-resource store resource namespace name :dry-run (or dry-run (and body-dry-run (plusp (length body-dry-run))))
                                 :uid (and preconditions (gethash "uid" preconditions))
                                 :resource-version (and preconditions (gethash "resourceVersion" preconditions))))
           (status-response "Success" "Deleted" (format nil "~A ~A deleted" (core-resource-kind resource) name) 200)))
        (t (core-resource-error 405 "MethodNotAllowed" "Method is not supported for this resource endpoint"))))))

(defun add-core-resource-openapi-paths (paths)
  "Add the OpenAPI path and operation entries for the core v1 resources served
   here (configmaps, secrets, podtemplates, replicationcontrollers -- plus their
   delete-collection and the replicationcontroller status and scale
   subresources) into PATHS, along with the Event paths. Returns PATHS."
  (dolist (resource '("configmaps" "secrets" "podtemplates" "replicationcontrollers"))
    (let* ((kind (core-resource-kind resource))
           (schema (concatenate 'string "io.k8s.api.core.v1." kind))
           (gvk (json-object "group" "" "version" "v1" "kind" kind))
           (collection (format nil "/api/v1/namespaces/{namespace}/~A" resource))
           (item (concatenate 'string collection "/{name}")))
      (labels ((parameter (name)
                 (json-object "name" name "in" "path" "required" t "schema" (json-object "type" "string")))
               (operation (verb action &key body)
                 (let ((operation
                         (json-object "operationId" (format nil "~ACoreV1Namespaced~A" action kind)
                                      "x-kubernetes-action" verb "x-kubernetes-group-version-kind" gvk
                                      "responses" (json-object "200" (json-object "description" "Success")))))
                   (when body
                     (setf (gethash "parameters" operation)
                           (vector (json-object "name" "fieldValidation" "in" "query"
                                                "schema" (json-object "type" "string"))))
                     (setf (gethash "requestBody" operation)
                           (json-object "required" t "content"
                                        (if (string= verb "patch")
                                            (json-object "application/strategic-merge-patch+json"
                                                         (json-object "schema" (reference-schema schema))
                                                         "application/merge-patch+json"
                                                         (json-object "schema" (reference-schema schema))
                                                         "application/json-patch+json"
                                                         (json-object "schema" (json-object "type" "array" "items" (json-object "type" "object"))))
                                            (json-object "application/json" (json-object "schema" (reference-schema schema)))))))
                   operation)))
        (setf (gethash collection paths)
              (json-object "parameters" (vector (parameter "namespace"))
                           "post" (operation "post" "create" :body t)
                           "get" (operation "list" "list"))
              (gethash item paths)
              (json-object "parameters" (vector (parameter "namespace") (parameter "name"))
                           "get" (operation "get" "read")
                           "put" (operation "put" "replace" :body t)
                           "patch" (operation "patch" "patch" :body t)
                           "delete" (operation "delete" "delete")))
        (when (member resource '("podtemplates" "replicationcontrollers") :test #'equal)
          (setf (gethash "delete" (gethash collection paths)) (operation "deletecollection" "deleteCollection")))
        (when (equal resource "replicationcontrollers")
          (dolist (subresource '("status" "scale"))
            (let ((schema (if (equal subresource "scale") "io.k8s.api.autoscaling.v1.Scale" schema)))
              (setf (gethash (concatenate 'string item "/" subresource) paths)
                    (json-object "parameters" (vector (parameter "namespace") (parameter "name"))
                                 "get" (operation "get" (concatenate 'string "read" subresource))
                                 "put" (operation "put" (concatenate 'string "replace" subresource) :body t)
                                 "patch" (operation "patch" (concatenate 'string "patch" subresource) :body t))))))))) 
  (add-event-openapi-paths paths nil)
  (when (equal *schema-reference-prefix* "#/definitions/") (add-event-openapi-paths paths t))
  paths)
