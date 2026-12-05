;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Structured authorization (KEP-3221). `gr8s serve --authorization-config` takes
;;;; upstream's AuthorizationConfiguration: an ordered chain of authorizers, each Node,
;;;; RBAC, Webhook, AlwaysAllow or AlwaysDeny. The first to allow or deny decides; one with
;;;; no opinion passes the request on, and a request no authorizer allows is refused. As
;;;; upstream's, system:masters is always allowed first. A Webhook authorizer asks its
;;;; server with a SubjectAccessReview, through the kubeconfig file its connectionInfo
;;;; names, may deny outright, skips requests its CEL matchConditions don't select, caches
;;;; its decisions for authorizedTTL and unauthorizedTTL, and on failure answers as its
;;;; failurePolicy says. Without the file the chain is gr8s's fixed one.

(in-package #:gr8s.apiserver)

(defparameter +authorization-config-api-versions+
  '("apiserver.config.k8s.io/v1" "apiserver.config.k8s.io/v1beta1" "apiserver.config.k8s.io/v1alpha1"))

(defstruct authorizer
  type name
  ;; Webhook only.
  (timeout 3) authorized-ttl unauthorized-ttl (cache-authorized t) (cache-unauthorized t)
  failure-policy cluster path (match-conditions '()) sar-version
  (cache (make-hash-table :test #'equal)) (lock (bt:make-lock "gr8s webhook authorizer cache")))

(defvar *authorization-metric-counts* (make-hash-table :test #'equal)
  "Counts by (metric . labels), labels an alist, for the authorization metrics upstream publishes.")
(defvar *authorization-metric-lock* (bt:make-lock "gr8s authorization metrics"))
(defvar *authorization-reload-timestamps* (make-hash-table :test #'equal)
  "The Unix time of the last automatic reload by (metric . status).")

(defun note-authorization-metric (metric &rest labels)
  "Count one event of METRIC with LABELS, a plist of label names and values."
  (bt:with-lock-held (*authorization-metric-lock*)
    (incf (gethash (cons metric (loop for (name value) on labels by #'cddr
                                      collect (cons (string-downcase (string name)) value)))
                   *authorization-metric-counts* 0))))

(defun authorization-metrics-text ()
  "Prometheus text for the structured authorization and authentication metrics: decisions,
webhook evaluations and fail-opens, match condition errors and exclusions, and reloads."
  (let ((rows (bt:with-lock-held (*authorization-metric-lock*)
                (sort (loop for key being the hash-keys of *authorization-metric-counts* using (hash-value count)
                            collect (list (car key) (cdr key) count))
                      #'string< :key (lambda (row) (format nil "~A~S" (first row) (second row))))))
        (stamps (bt:with-lock-held (*authorization-metric-lock*)
                  (loop for key being the hash-keys of *authorization-reload-timestamps* using (hash-value time)
                        collect (list (car key) (cdr key) time))))
        (helped '()))
    (with-output-to-string (out)
      (flet ((labels-text (labels) (format nil "~{~A~^,~}" (mapcar (lambda (label) (format nil "~A=~S" (car label) (cdr label))) labels))))
        (loop for (metric labels count) in rows
              do (unless (member metric helped :test #'string=)
                   (push metric helped)
                   (format out "# HELP ~A ~A~%# TYPE ~A counter~%" metric
                           (cdr (assoc metric '(("apiserver_authorization_decisions_total" . "Total number of terminal decisions made by an authorizer split by authorizer type, name, and decision.")
                                                ("apiserver_authorization_webhook_evaluations_total" . "Round-trips to authorization webhooks.")
                                                ("apiserver_authorization_webhook_evaluations_fail_open_total" . "NoOpinion results due to webhook timeout or error.")
                                                ("apiserver_authorization_match_condition_evaluation_errors_total" . "Total number of errors when an authorization webhook encounters a match condition error split by authorizer type and name.")
                                                ("apiserver_authorization_match_condition_exclusions_total" . "Total number of exclusions when an authorization webhook is skipped because match conditions exclude it.")
                                                ("apiserver_authorization_config_controller_automatic_reloads_total" . "Total number of automatic reloads of authorization configuration split by status and apiserver identity.")
                                                ("apiserver_authentication_config_controller_automatic_reloads_total" . "Total number of automatic reloads of authentication configuration split by status and apiserver identity."))
                                       :test #'string=))
                           metric))
                 (format out "~A{~A} ~D~%" metric (labels-text labels) count))
        (loop for (metric status time) in stamps
              do (format out "# HELP ~A Timestamp of the last automatic reload of the configuration split by status and apiserver identity.~%# TYPE ~A gauge~%~A{apiserver_id_hash=~S,status=~S} ~D~%"
                         metric metric metric (apiserver-id-hash) status time))))))

(defun apiserver-id-hash ()
  "The sha256 hash of this API server's identity, as upstream's reload metrics label it."
  (format nil "sha256:~A" (ironclad:byte-array-to-hex-string
                           (ironclad:digest-sequence :sha256 (trivial-utf-8:string-to-utf-8-bytes
                                                              (format nil "apiserver-~A" (or (ignore-errors (machine-instance)) "gr8s")))))))

(defun note-configuration-reload (kind status)
  "Count an automatic reload of the KIND (authorization or authentication) configuration that ended in STATUS."
  (let ((metric (format nil "apiserver_~A_config_controller_automatic_reloads_total" kind)))
    (note-authorization-metric metric :apiserver_id_hash (apiserver-id-hash) :status status)
    (bt:with-lock-held (*authorization-metric-lock*)
      (setf (gethash (cons (format nil "apiserver_~A_config_controller_automatic_reload_last_timestamp_seconds" kind) status)
                     *authorization-reload-timestamps*)
            (- (get-universal-time) 2208988800)))))

(defun authorization-config-error (control &rest arguments)
  (error "authorization configuration: ~?" control arguments))

(defun authorization-duration-seconds (text path &key (minimum 0) maximum)
  "TEXT, a Go duration, in seconds, or an error naming PATH."
  (let ((nanos (and (stringp text) (cel-parse-duration text))))
    (unless (and nanos (> nanos (* minimum 1000000000)))
      (authorization-config-error "~A: Invalid value: ~S: must be a duration greater than ~Ds" path text minimum))
    (let ((seconds (/ nanos 1000000000)))
      (when (and maximum (> seconds maximum))
        (authorization-config-error "~A: Invalid value: ~S: must be no more than ~Ds" path text maximum))
      seconds)))

(defun parse-webhook-authorizer (webhook path name)
  "The webhook settings of the authorizer NAME, checked as upstream's ValidateAuthorizationConfiguration does."
  (unless (hash-table-p webhook)
    (authorization-config-error "~A.webhook: Required value: required when type=Webhook" path))
  (let* ((path (format nil "~A.webhook" path))
         (connection (gethash "connectionInfo" webhook))
         (connection-type (and (hash-table-p connection) (gethash "type" connection)))
         (kubeconfig (and (hash-table-p connection) (gethash "kubeConfigFile" connection)))
         (policy (gethash "failurePolicy" webhook))
         (version (gethash "subjectAccessReviewVersion" webhook))
         (conditions (let ((value (gethash "matchConditions" webhook))) (if (vectorp value) (coerce value 'list) nil))))
    (unless (member version '("v1" "v1beta1") :test #'equal)
      (authorization-config-error "~A.subjectAccessReviewVersion: Unsupported value: ~S: supported values: \"v1\", \"v1beta1\"" path version))
    (unless (member policy '("NoOpinion" "Deny") :test #'equal)
      (authorization-config-error "~A.failurePolicy: Unsupported value: ~S: supported values: \"NoOpinion\", \"Deny\"" path policy))
    (when (and conditions (not (equal "v1" (gethash "matchConditionSubjectAccessReviewVersion" webhook))))
      (authorization-config-error "~A.matchConditionSubjectAccessReviewVersion: Unsupported value: ~S: supported values: \"v1\""
                                  path (gethash "matchConditionSubjectAccessReviewVersion" webhook)))
    (cond
      ((equal connection-type "KubeConfigFile")
       (unless (and (stringp kubeconfig) (uiop:absolute-pathname-p kubeconfig))
         (authorization-config-error "~A.connectionInfo.kubeConfigFile: Invalid value: ~S: must be an absolute path" path kubeconfig)))
      ;; As upstream: InClusterConfig is for webhooks calling kube-apiserver's own
      ;; SubjectAccessReview API, and is not allowed for kube-apiserver itself.
      ((equal connection-type "InClusterConfig")
       (authorization-config-error "~A.connectionInfo.type: Unsupported value: \"InClusterConfig\": InClusterConfig is not allowed for kube-apiserver" path))
      (t (authorization-config-error "~A.connectionInfo.type: Unsupported value: ~S: supported values: \"KubeConfigFile\", \"InClusterConfig\""
                                     path connection-type)))
    (let ((server (gethash "server"
                           (gethash "cluster"
                                    (let* ((config (handler-case (cl-safe-yaml:parse-yaml (uiop:read-file-string kubeconfig))
                                                     (error (condition)
                                                       (authorization-config-error "~A.connectionInfo.kubeConfigFile: ~A" path condition))))
                                           (clusters (gethash "clusters" config)))
                                      (if (and (vectorp clusters) (plusp (length clusters)))
                                          (aref clusters 0)
                                          (authorization-config-error "~A.connectionInfo.kubeConfigFile: names no cluster" path)))))))
      (make-authorizer
       :type "Webhook" :name name
       :timeout (authorization-duration-seconds (gethash "timeout" webhook) (format nil "~A.timeout" path) :maximum 30)
       :authorized-ttl (authorization-duration-seconds (gethash "authorizedTTL" webhook) (format nil "~A.authorizedTTL" path))
       :unauthorized-ttl (authorization-duration-seconds (gethash "unauthorizedTTL" webhook) (format nil "~A.unauthorizedTTL" path))
       :cache-authorized (not (eq nil (gethash "cacheAuthorizedRequests" webhook t)))
       :cache-unauthorized (not (eq nil (gethash "cacheUnauthorizedRequests" webhook t)))
       :failure-policy policy :sar-version version
       :cluster (gr8s.kube-client:cluster-from-kubeconfig kubeconfig)
       :path (let ((uri (puri:parse-uri server))) (or (puri:uri-path uri) "/"))
       :match-conditions
       (loop for condition in conditions
             for index from 0
             collect (handler-case (let ((*cel-declared-variables* '("request"))
                                         ;; Here request is a SubjectAccessReview's spec, not an admission request.
                                         (cl-cel::+cel-admission-request-fields+
                                           '("user" "uid" "groups" "extra" "resourceAttributes" "nonResourceAttributes")))
                                     (compile-cel-expression (gethash "expression" condition)))
                       (error (problem)
                         (authorization-config-error "~A.matchConditions[~D].expression: Invalid value: ~S: compilation failed: ~A"
                                                     path index (gethash "expression" condition) problem))))))))

(defun parse-authorization-configuration (object)
  "The ordered AUTHORIZER list in the decoded AuthorizationConfiguration OBJECT, checked as
upstream checks it; signals an error naming what is wrong."
  (unless (hash-table-p object) (authorization-config-error "must be an AuthorizationConfiguration object"))
  (unless (member (gethash "apiVersion" object) +authorization-config-api-versions+ :test #'equal)
    (authorization-config-error "apiVersion ~S is not one of ~{~A~^, ~}" (gethash "apiVersion" object)
                                +authorization-config-api-versions+))
  (unless (equal "AuthorizationConfiguration" (gethash "kind" object))
    (authorization-config-error "kind ~S must be AuthorizationConfiguration" (gethash "kind" object)))
  (let ((entries (gethash "authorizers" object)) (names '()) (types '()))
    (unless (and (vectorp entries) (plusp (length entries)))
      (authorization-config-error "authorizers: Required value: at least one authorizer is required"))
    (loop for entry across entries
          for index from 0
          for path = (format nil "authorizers[~D]" index)
          for type = (gethash "type" entry)
          for name = (gethash "name" entry)
          collect (progn
                    (unless (member type '("Webhook" "RBAC" "Node" "AlwaysAllow" "AlwaysDeny") :test #'equal)
                      (authorization-config-error "~A.type: Unsupported value: ~S: supported values: \"AlwaysAllow\", \"AlwaysDeny\", \"Node\", \"RBAC\", \"Webhook\"" path type))
                    (unless (and (stringp name) (dns-label-p name))
                      (authorization-config-error "~A.name: Invalid value: ~S: must be a lowercase RFC 1123 label" path name))
                    (when (member name names :test #'equal)
                      (authorization-config-error "~A.name: Duplicate value: ~S" path name))
                    (push name names)
                    (unless (equal type "Webhook")
                      (when (member type types :test #'equal)
                        (authorization-config-error "~A.type: Duplicate value: ~S" path type))
                      (when (gethash "webhook" entry)
                        (authorization-config-error "~A.webhook: Invalid value: non-null webhook config is only allowed for type Webhook" path)))
                    (push type types)
                    (if (equal type "Webhook")
                        (parse-webhook-authorizer (gethash "webhook" entry) path name)
                        (make-authorizer :type type :name name))))))

(defun load-authorization-configuration-file (path)
  "The authorizers in the YAML or JSON AuthorizationConfiguration at PATH."
  (parse-authorization-configuration
   (handler-case (cl-safe-yaml:parse-yaml (uiop:read-file-string path))
     (error (condition) (authorization-config-error "~A: ~A" path condition)))))

;;; Webhooks

(defun subject-access-review-spec (identity verb group resource name namespace url)
  "The SubjectAccessReview spec describing a request, as kube-apiserver sends its webhooks."
  (let ((spec (core-object "user" (api-identity-username identity)
                           "groups" (coerce (api-identity-groups identity) 'vector))))
    (let* ((actor (gr8s.resources::api-identity-actor identity)))
      (when (gethash "uid" actor) (setf (gethash "uid" spec) (gethash "uid" actor)))
      (when (gethash "extra" actor) (setf (gethash "extra" spec) (gethash "extra" actor))))
    (if url
        (setf (gethash "nonResourceAttributes" spec) (core-object "path" url "verb" verb))
        (let* ((slash (and resource (position #\/ resource)))
               (attributes (core-object "verb" verb "group" (or group "")
                                        "resource" (if slash (subseq resource 0 slash) (or resource "")))))
          (when slash (setf (gethash "subresource" attributes) (subseq resource (1+ slash))))
          (when (and name (plusp (length name))) (setf (gethash "name" attributes) name))
          (when (and namespace (plusp (length namespace))) (setf (gethash "namespace" attributes) namespace))
          (setf (gethash "resourceAttributes" spec) attributes)))
    spec))

(defvar *authorization-webhook-call*
  (lambda (authorizer review)
    (gr8s.kube-client:kube-request (authorizer-cluster authorizer) :post (authorizer-path authorizer)
                                   :body review :timeout (authorizer-timeout authorizer)))
  "Send a SubjectAccessReview to a webhook authorizer's server, returning its answer; tests replace it.")

(defun webhook-authorizer-decision (authorizer spec)
  "AUTHORIZER's decision on SPEC: :allow, :deny or NIL for no opinion, cached as configured."
  (when (authorizer-match-conditions authorizer)
    (handler-case
        (unless (every (lambda (program)
                         (eq t (with-cel-budget (1000000) (evaluate-cel-value program (list (cons "request" spec))))))
                       (authorizer-match-conditions authorizer))
          (note-authorization-metric "apiserver_authorization_match_condition_exclusions_total"
                                     :type "Webhook" :name (authorizer-name authorizer))
          (return-from webhook-authorizer-decision nil))
      (error ()
        (note-authorization-metric "apiserver_authorization_match_condition_evaluation_errors_total"
                                   :type "Webhook" :name (authorizer-name authorizer))
        (return-from webhook-authorizer-decision
          (and (equal "Deny" (authorizer-failure-policy authorizer)) :deny)))))
  (let* ((key (com.inuoe.jzon:stringify spec))
         (now (get-universal-time))
         (cached (bt:with-lock-held ((authorizer-lock authorizer)) (gethash key (authorizer-cache authorizer)))))
    (if (and cached (< now (car cached)))
        (cdr cached)
        (let ((decision
                (handler-case
                    (let* ((review (core-object "apiVersion" (format nil "authorization.k8s.io/~A" (authorizer-sar-version authorizer))
                                                "kind" "SubjectAccessReview" "spec" spec))
                           (answer (funcall *authorization-webhook-call* authorizer review))
                           (status (and (hash-table-p answer) (gethash "status" answer))))
                      (unless (hash-table-p status) (error "the webhook's answer has no status"))
                      (note-authorization-metric "apiserver_authorization_webhook_evaluations_total"
                                                 :name (authorizer-name authorizer) :result "success")
                      (cond ((eq t (gethash "allowed" status)) :allow)
                            ((eq t (gethash "denied" status)) :deny)
                            (t :no-opinion)))
                  (error (condition)
                    (format *error-output* "gr8s authorization webhook ~A failed: ~A~%" (authorizer-name authorizer) condition)
                    (let ((result (if (search "timed out" (string-downcase (princ-to-string condition))) "timeout" "error")))
                      (note-authorization-metric "apiserver_authorization_webhook_evaluations_total"
                                                 :name (authorizer-name authorizer) :result result)
                      (when (equal "NoOpinion" (authorizer-failure-policy authorizer))
                        (note-authorization-metric "apiserver_authorization_webhook_evaluations_fail_open_total"
                                                   :name (authorizer-name authorizer) :result result)))
                    (return-from webhook-authorizer-decision
                      (and (equal "Deny" (authorizer-failure-policy authorizer)) :deny))))))
          (let ((ttl (if (eq decision :allow)
                         (and (authorizer-cache-authorized authorizer) (authorizer-authorized-ttl authorizer))
                         (and (authorizer-cache-unauthorized authorizer) (authorizer-unauthorized-ttl authorizer)))))
            (when ttl
              (bt:with-lock-held ((authorizer-lock authorizer))
                (when (> (hash-table-count (authorizer-cache authorizer)) 10000) (clrhash (authorizer-cache authorizer)))
                (setf (gethash key (authorizer-cache authorizer)) (cons (+ now (ceiling ttl)) decision)))))
          (if (eq decision :no-opinion) nil decision)))))

(defun authorizer-chain-decision (authorizers store identity verb group resource name namespace url)
  "The first decision AUTHORIZERS give, in order, on a request: :allow or :deny, or NIL when none
has an opinion, which refuses it."
  (dolist (authorizer authorizers nil)
    (let ((decision
            (let ((type (authorizer-type authorizer)))
              (cond
                ((equal type "AlwaysAllow") :allow)
                ((equal type "AlwaysDeny") :deny)
                ((equal type "Node")
                 (and (gr8s.resources::node-authorizer-allows-p store identity verb group resource name namespace) :allow))
                ((equal type "RBAC")
                 (and (gr8s.resources::rbac-authorized-p store identity verb group resource name namespace url) :allow))
                ((equal type "Webhook")
                 (webhook-authorizer-decision authorizer (subject-access-review-spec identity verb group resource name namespace url)))))))
      (when decision
        (note-authorization-metric "apiserver_authorization_decisions_total"
                                   :decision (if (eq decision :allow) "allowed" "denied")
                                   :name (authorizer-name authorizer) :type (authorizer-type authorizer))
        (return decision)))))

(defun install-authorization-configuration (authorizers)
  "Make AUTHORIZERS the authorization chain, or restore gr8s's fixed one when NIL."
  (setf gr8s.resources::*authorizer-chain*
        (and authorizers
             (lambda (store identity verb group resource name namespace url)
               (authorizer-chain-decision authorizers store identity verb group resource name namespace url)))))

;;; Reload

(defparameter +authorization-config-reload-seconds+ 60
  "How often --authorization-config is checked for changes, as kube-apiserver reloads it.")

(defun reload-authorization-configuration (path last-text)
  "Read PATH again and, when its text changed from LAST-TEXT and is valid, install it as the
authorization chain, counting the reload. Returns the text in force; an invalid change is
reported and the running chain kept, as kube-apiserver keeps it."
  (let ((text (ignore-errors (uiop:read-file-string path))))
    (if (or (null text) (equal text last-text))
        last-text
        (handler-case
            (let ((authorizers (parse-authorization-configuration
                                (handler-case (cl-safe-yaml:parse-yaml text)
                                  (error (condition) (authorization-config-error "~A: ~A" path condition))))))
              (install-authorization-configuration authorizers)
              (note-configuration-reload "authorization" "success")
              (format *error-output* "gr8s: reloaded authorization configuration ~A~%" path)
              text)
          (error (condition)
            (note-configuration-reload "authorization" "failure")
            (format *error-output* "gr8s: keeping the running authorization configuration; ~A~%" condition)
            last-text)))))

(defun start-authorization-config-reloader (path)
  "Watch the --authorization-config file at PATH, reloading it when it changes."
  (let ((text (ignore-errors (uiop:read-file-string path))))
    (bt:make-thread (lambda ()
                      (loop (sleep +authorization-config-reload-seconds+)
                            (setf text (reload-authorization-configuration path text))))
                    :name "gr8s authorization config reloader")))

(setf gr8s.resources::*note-authentication-reload*
      (lambda (status) (note-configuration-reload "authentication" status)))
