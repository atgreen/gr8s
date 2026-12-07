;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; API server tracing (KEP-647). `gr8s serve --tracing-config-file` takes upstream's
;;;; TracingConfiguration: an OTLP/gRPC collector endpoint (localhost:4317 by default)
;;;; and samplingRatePerMillion (0 by default). Each API request then gets a SERVER span
;;;; named KubernetesAPI, joining the trace its W3C traceparent names, sampled as
;;;; upstream's ParentBased(TraceIDRatioBased) sampler does, and finished spans go to the
;;;; collector in batches over gRPC, as the API server's OTLP exporter sends them.
;;;; Without the file nothing is traced.

(in-package #:gr8s.otel)

(defstruct (tracing-configuration (:conc-name tracing-))
  (host "localhost") (port 4317) (sampling-rate-per-million 0))

(defvar *apiserver-tracing* nil
  "The API server's TracingConfiguration, from --tracing-config-file, or NIL: no spans.")

(defvar *apiserver-span-queue* (make-otel-queue "apiserver spans" (lambda (spans) (export-apiserver-spans spans)))
  "The API server's finished, sampled spans on their way to the collector.")

(defparameter +tracing-api-versions+
  '("apiserver.config.k8s.io/v1" "apiserver.config.k8s.io/v1beta1" "apiserver.config.k8s.io/v1alpha1"))

(defun tracing-endpoint-host-port (endpoint)
  "ENDPOINT's host and port, from host:port or dns:///host:port as a gRPC target names them,
or NIL when it names neither."
  (let* ((target (if (uiop:string-prefix-p "dns:///" endpoint) (subseq endpoint 7) endpoint))
         (colon (position #\: target :from-end t))
         (host (and colon (string-trim "[]" (subseq target 0 colon))))
         (port (and colon (ignore-errors (parse-integer target :start (1+ colon))))))
    (when (and host (plusp (length host)) (not (find #\/ host)) port (< 0 port 65536))
      (values host port))))

(defun parse-tracing-configuration (object &key embedded)
  "A TRACING-CONFIGURATION from the decoded TracingConfiguration OBJECT, checked as upstream's
ValidateTracingConfiguration checks it; signals an error naming what is wrong. EMBEDDED allows
the kubelet's form, its configuration's tracing block, which has no apiVersion and kind."
  (unless (hash-table-p object) (error "tracing configuration must be a TracingConfiguration object"))
  (let ((version (gethash "apiVersion" object)) (kind (gethash "kind" object))
        (rate (gethash "samplingRatePerMillion" object 0))
        (endpoint (gethash "endpoint" object "localhost:4317")))
    (unless (or (and embedded (null version))
                (member version +tracing-api-versions+ :test #'equal))
      (error "tracing configuration apiVersion ~S is not one of ~{~A~^, ~}" version +tracing-api-versions+))
    (unless (or (and embedded (null kind)) (equal kind "TracingConfiguration"))
      (error "tracing configuration kind ~S must be TracingConfiguration" kind))
    (unless (integerp rate)
      (error "samplingRatePerMillion: Invalid value: ~S: must be an integer" rate))
    (when (minusp rate)
      (error "samplingRatePerMillion: Invalid value: ~D: sampling rate must be positive" rate))
    (when (> rate 1000000)
      (error "samplingRatePerMillion: Invalid value: ~D: sampling rate per million must be less than or equal to one million" rate))
    (multiple-value-bind (host port) (and (stringp endpoint) (tracing-endpoint-host-port endpoint))
      (unless host (error "endpoint: Invalid value: ~S: must be host:port" endpoint))
      (make-tracing-configuration :host host :port port :sampling-rate-per-million rate))))

(defun load-tracing-configuration-file (path &key embedded)
  "The TRACING-CONFIGURATION in the YAML or JSON file at PATH; EMBEDDED as PARSE-TRACING-CONFIGURATION."
  (parse-tracing-configuration
   (handler-case (gr8s.resources::parse-yaml (uiop:read-file-string path))
     (gr8s.model::kubernetes-error (condition)
       (error "tracing configuration ~A: ~A" path (gr8s.model::kubernetes-error-message condition))))
   :embedded embedded))

(defun tracing-ratio-sampled-p (trace-id rate)
  "Whether TraceIDRatioBased samples TRACE-ID at RATE per million: the trace ID's last eight
bytes, read big-endian and shifted right once, fall below the fraction of 2^63."
  (< (ash (parse-integer trace-id :start 16 :end 32 :radix 16) -1)
     (floor (* rate (expt 2 63)) 1000000)))

(defun start-apiserver-span (method path &key traceparent tracestate user-agent)
  "A KubernetesAPI SERVER span for a request of METHOD on PATH, joining the trace TRACEPARENT
names, or NIL when the API server isn't traced."
  (let ((configuration *apiserver-tracing*))
    (when configuration
      (multiple-value-bind (trace-id parent sampled) (parse-traceparent traceparent)
        (let ((trace-id (or trace-id (otel-random-id 16))))
          (%make-span :trace-id trace-id :span-id (otel-random-id 8) :parent-span-id parent
                      :tracestate (and parent (stringp tracestate) (plusp (length tracestate)) tracestate)
                      ;; ParentBased: a caller's decision stands; a new trace goes by its ID.
                      :sampled-p (if parent
                                     sampled
                                     (tracing-ratio-sampled-p trace-id (tracing-sampling-rate-per-million configuration)))
                      :name "KubernetesAPI" :start-ns (otel-now-ns)
                      :attributes (remove nil (list (cons "http.request.method" (string-upcase (string method)))
                                                    (cons "url.path" path)
                                                    (and user-agent (cons "user_agent.original" user-agent))))))))))

(defvar *apiserver-current-span* nil
  "The API server span the current request is inside, the parent of the spans it starts.")

(defun start-apiserver-child-span (name &key (parent *apiserver-current-span*) attributes)
  "An INTERNAL span NAME with ATTRIBUTES, an alist, under PARENT, sampled as PARENT is; NIL
without a parent, as an untraced request starts none."
  (when parent
    (%make-span :trace-id (span-trace-id parent) :span-id (otel-random-id 8)
                :parent-span-id (span-span-id parent) :sampled-p (span-sampled-p parent)
                :name name :kind 1 :start-ns (otel-now-ns)
                :attributes (reverse (remove nil attributes :key #'cdr)))))

(defun end-apiserver-child-span (span &key error message)
  "Finish child SPAN, an error when ERROR, and queue it when sampled."
  (when span
    (setf (span-end-ns span) (otel-now-ns))
    (when error (setf (span-status-code span) 2 (span-status-message span) message))
    (when (span-sampled-p span) (otel-enqueue *apiserver-span-queue* span))
    span))

;;; Storage spans. Upstream's etcd3 store starts "Create etcd3", "Get etcd3", "GuaranteedUpdate
;;; etcd3" and the like under the request's span; gr8s's store is no etcd, so its spans are
;;; named for the operation on the store, with the object's key as attributes.

(defun call-with-storage-span (operation resource namespace name thunk)
  "Call THUNK, the store OPERATION on RESOURCE NAMESPACE NAME, inside a child span of the
current API request's span, an error when THUNK unwinds with one."
  (let ((span (start-apiserver-child-span (format nil "~A store" operation)
                                          :attributes (list (cons "resource" resource)
                                                            (cons "namespace" namespace)
                                                            (cons "name" name))))
        (failure nil) (done nil))
    (if (null span)
        (funcall thunk)
        (unwind-protect
             (multiple-value-prog1
                 (handler-bind ((error (lambda (condition) (setf failure condition))))
                   (funcall thunk))
               (setf done t))
          (end-apiserver-child-span span :error (not done)
                                         :message (and (not done) failure
                                                       (ignore-errors (princ-to-string failure))))))))

(defun end-apiserver-span (span status-code)
  "Finish SPAN with the response's STATUS-CODE, an error for a 5xx, and queue it when sampled."
  (when span
    (span-set-attribute span "http.response.status_code" status-code)
    (setf (span-end-ns span) (otel-now-ns))
    (when (and (integerp status-code) (>= status-code 500)) (setf (span-status-code span) 2))
    (when (span-sampled-p span) (otel-enqueue *apiserver-span-queue* span))
    span))

;;; OTLP/gRPC export

(defun otlp-any-value (value)
  (let ((any (make-instance 'gr8s.otlp.trace.v1::any-value)))
    (etypecase value
      (string (setf (gr8s.otlp.trace.v1::string-value any) value
                    (gr8s.otlp.trace.v1::value-case any) :string-value))
      (integer (setf (gr8s.otlp.trace.v1::int-value any) value
                     (gr8s.otlp.trace.v1::value-case any) :int-value))
      ((member t) (setf (gr8s.otlp.trace.v1::bool-value any) t
                        (gr8s.otlp.trace.v1::value-case any) :bool-value))
      (real (setf (gr8s.otlp.trace.v1::double-value any) (float value 1d0)
                  (gr8s.otlp.trace.v1::value-case any) :double-value)))
    any))

(defun otlp-key-values (alist)
  (loop for (key . value) in alist
        collect (make-instance 'gr8s.otlp.trace.v1::key-value :key key :value (otlp-any-value value))))

(defun otlp-span (span)
  "SPAN as an OTLP protobuf Span."
  (make-instance 'gr8s.otlp.trace.v1::span
                 :trace-id (ironclad:hex-string-to-byte-array (span-trace-id span))
                 :span-id (ironclad:hex-string-to-byte-array (span-span-id span))
                 :parent-span-id (if (span-parent-span-id span)
                                     (ironclad:hex-string-to-byte-array (span-parent-span-id span))
                                     (make-array 0 :element-type '(unsigned-byte 8)))
                 :trace-state (or (span-tracestate span) "")
                 :name (span-name span) :kind (span-kind span) :flags 1
                 :start-time-unix-nano (span-start-ns span) :end-time-unix-nano (span-end-ns span)
                 :attributes (otlp-key-values (reverse (span-attributes span)))
                 :status (make-instance 'gr8s.otlp.trace.v1::status :code (span-status-code span)
                                                                    :message (or (span-status-message span) ""))))

(defun otlp-trace-request (service-name host-name default-scope spans)
  "The ExportTraceServiceRequest carrying SPANS from SERVICE-NAME on HOST-NAME, one ScopeSpans
per instrumentation scope; a span without one is DEFAULT-SCOPE's."
  (let ((scopes '()))
    (dolist (span spans)
      (let* ((scope (or (span-scope span) default-scope))
             (cell (assoc scope scopes :test #'equal)))
        (if cell (push span (cdr cell)) (push (list scope span) scopes))))
    (make-instance
     'gr8s.otlp.trace.v1::export-trace-service-request
     :resource-spans
     (list (make-instance
            'gr8s.otlp.trace.v1::resource-spans
            :resource (make-instance 'gr8s.otlp.trace.v1::resource
                                     :attributes (otlp-key-values
                                                  (list (cons "service.name" service-name)
                                                        (cons "service.version" (gr8s.foundation::kubernetes-git-version))
                                                        (cons "host.name" host-name))))
            :scope-spans (loop for (scope . scoped) in (reverse scopes)
                               collect (make-instance 'gr8s.otlp.trace.v1::scope-spans
                                                      :scope (make-instance 'gr8s.otlp.trace.v1::instrumentation-scope
                                                                            :name scope :version "")
                                                      :spans (mapcar #'otlp-span (reverse scoped)))))))))

(defun apiserver-trace-request (spans)
  "The ExportTraceServiceRequest carrying SPANS from the API server."
  (otlp-trace-request "apiserver" (or (ignore-errors (machine-instance)) "unknown") "k8s.io/apiserver" spans))

(defun export-otlp-trace-request (configuration request)
  "Send REQUEST to CONFIGURATION's collector over OTLP/gRPC; true when it took it."
  (let ((channel (ag-grpc:make-channel (tracing-host configuration) (tracing-port configuration)
                                       :timeout +otel-export-seconds+)))
    (unwind-protect
         (multiple-value-bind (response status)
             (gr8s.otlp.trace.v1::trace-service-export
              (gr8s.otlp.trace.v1::make-trace-service-stub channel) request
              :timeout +otel-export-seconds+)
           (declare (ignore response))
           (eql status ag-grpc:+grpc-status-ok+))
      (ag-grpc:channel-close channel))))

(defun export-apiserver-spans (spans)
  "Send SPANS to the configured collector over OTLP/gRPC; true when it took them."
  (let ((configuration *apiserver-tracing*))
    (when configuration
      (export-otlp-trace-request configuration (apiserver-trace-request spans)))))
