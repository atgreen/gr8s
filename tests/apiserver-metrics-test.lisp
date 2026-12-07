;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Verify apiserver_request_total and apiserver_request_duration_seconds through
;;;; the real HTTP listener: upstream's verb, scope and label rules, which requests
;;;; are left out, the histogram's buckets, and the bound on label sets.

(in-package #:gr8s/tests)

(def-suite apiserver-metrics :in gr8s)
(in-suite apiserver-metrics)

(test optional-control-plane-metrics-provider-is-exposed-by-the-real-listener
  (with-temporary-store (store path)
    (values path)
    (let ((server nil) (calls 0))
      (unwind-protect
           (progn
             (setf server (start-http-test-server
                           :store store :runtime (make-fake-runtime)
                           :control-plane-metrics-fn
                           (lambda () (incf calls) (format nil "gr8s_raft_term 42~%"))))
             (multiple-value-bind (body code) (apiserver-metrics-request "/metrics")
               (is (= 200 code))
               (is (search "gr8s_raft_term 42" body))
               (is (= 1 calls))))
        (when server (stop-server server))))))

(test lisp-memory-metrics-report-real-counters-and-omit-unobserved-gc
  (let ((gr8s.server::*heap-after-gc* 0)
        (sb-ext:*gc-run-time* (* 5 internal-time-units-per-second)))
    (let ((text (gr8s.server::memory-metrics-text)))
      (is (search "# TYPE gr8s_lisp_allocated_bytes_total counter" text))
      (is (search "gr8s_lisp_gc_cpu_seconds_total 5" text))
      (let* ((line (find-if (lambda (line) (uiop:string-prefix-p "gr8s_lisp_heap_limit_bytes " line))
                            (uiop:split-string text :separator '(#\Newline))))
             (*read-eval* nil) (*read-default-float-format* 'double-float))
        (is (= (sb-ext:dynamic-space-size) (read-from-string (subseq line (1+ (position #\Space line)))))))
      (is (search "# TYPE gr8s_lisp_heap_used_bytes gauge" text))
      (is-false (search "gr8s_lisp_heap_after_gc_bytes" text))
      (is-false (search "gr8s_watch_history" text)))
    (setf gr8s.server::*heap-after-gc* 123456)
    (is (search "gr8s_lisp_heap_after_gc_bytes 123456" (gr8s.server::memory-metrics-text)))))

(test lisp-memory-metrics-scrape-is-read-only-and-history-labels-are-bounded
  (with-temporary-store (store path)
    (values path)
    (gr8s.resources::create-core-resource store "namespaces"
                                (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "metrics-example")) nil)
    (let ((revision (gr8s.store::pod-store-resource-revision store))
          (bytes (reduce #'+ (gr8s.store::pod-store-template-history store)
                         :key #'gr8s.resources::template-history-entry-bytes))
          (server nil))
      (unwind-protect
           (progn
             (setf server (start-http-test-server :store store :runtime (make-fake-runtime)))
             (multiple-value-bind (body code) (apiserver-metrics-request "/metrics")
               (is (= 200 code))
               (is (search "gr8s_lisp_heap_used_bytes " body))
               (is (search "gr8s_datastore_filesystem_stats_available 1" body))
               (is (search "gr8s_datastore_filesystem_capacity_bytes " body))
               (is (search "gr8s_datastore_filesystem_inodes_free " body))
               (is (search "gr8s_datastore_file_size_bytes{file=\"core_checkpoint\"} " body))
               (is (search "gr8s_datastore_file_present{file=\"raft_wal\"} 0" body))
               (is (search "gr8s_workload_objects{kind=\"deployments\"} 0" body))
               (is (search "gr8s_workload_generation_lag_objects{kind=\"deployments\"} 0" body))
               (is (search (format nil "gr8s_watch_history_bytes{kind=\"resources\"} ~D" bytes) body))
               (is (search "gr8s_watch_history_entries{kind=\"nodes\"} " body))
               (is (search "gr8s_watch_history_entries{kind=\"pods\"} " body))
               (is-false (search "metrics-example" body)))
             (is (= revision (gr8s.store::pod-store-resource-revision store)))
             ;; The collector remains read-only even while the application gate
             ;; is closed; it does not enter the consensus transaction wrapper.
             (gr8s.store::quiesce-store-access store)
             (unwind-protect
                  (progn
                    (is (search "gr8s_watch_history_bytes" (gr8s.server::memory-metrics-text store)))
                    (is (= revision (gr8s.store::pod-store-resource-revision store))))
               (gr8s.store::resume-store-access store)))
        (when server (stop-server server))))))

(test datastore-filesystem-metrics-measure-real-capacity-without-application-access
  (with-temporary-store (store path)
    (let ((revision (gr8s.store::pod-store-resource-revision store)))
      (gr8s.store::quiesce-store-access store)
      (unwind-protect
           (let ((text (gr8s.server::datastore-filesystem-metrics-text store)))
             (flet ((sample (suffix)
                      (let* ((prefix (concatenate 'string "gr8s_datastore_filesystem_" suffix " "))
                             (line (find-if (lambda (line) (uiop:string-prefix-p prefix line))
                                            (uiop:split-string text :separator '(#\Newline))))
                             (*read-eval* nil)
                             ;; Large counts render in scientific notation, which
                             ;; must read back as the doubles that produced them:
                             ;; a single-float read loses integer exactness past
                             ;; 2^24, breaking the inode identity on big disks.
                             (*read-default-float-format* 'double-float))
                        (read-from-string (subseq line (length prefix))))))
               (is (= 1 (sample "stats_available")))
               (is (plusp (sample "capacity_bytes")))
               (is (<= 0 (sample "available_bytes") (sample "capacity_bytes")))
               (is (<= 0 (sample "used_bytes") (sample "capacity_bytes")))
               (is (<= 0 (sample "inodes_free") (sample "inodes")))
               (is (= (sample "inodes_used") (- (sample "inodes") (sample "inodes_free")))))
             (is-false (search (namestring path) text))
             (is-false (search "{" text))
             (is (= revision (gr8s.store::pod-store-resource-revision store))))
        (gr8s.store::resume-store-access store)))))

(test datastore-filesystem-measurement-failure-is-not-zero-capacity
  (with-temporary-store (store path)
    (values path)
    (let ((original (symbol-function 'gr8s.kubelet::filesystem-statistics)) (calls 0))
      (unwind-protect
           (progn
             (setf (symbol-function 'gr8s.kubelet::filesystem-statistics)
                   (lambda (path) (declare (ignore path))
                     (incf calls) (error "injected-stat-failure")))
             (let ((text (gr8s.server::datastore-filesystem-metrics-text store)))
               (is (search "gr8s_datastore_filesystem_stats_available 0" text))
               (is-false (search "capacity_bytes" text))
               (is-false (search "inodes_free" text))
               (is-false (search "injected-stat-failure" text)))
             (is (equal "" (gr8s.server::datastore-filesystem-metrics-text)))
             (is (= 1 calls)))
        (setf (symbol-function 'gr8s.kubelet::filesystem-statistics) original)))))

(defun datastore-file-metric-value (text metric file)
  (let* ((prefix (format nil "~A{file=~S} " metric file))
         (line (find-if (lambda (line) (uiop:string-prefix-p prefix line))
                        (uiop:split-string text :separator '(#\Newline))))
         (*read-eval* nil))
    (when line (read-from-string (subseq line (length prefix))))))

(test datastore-file-metrics-follow-real-journal-growth-and-checkpoint-replacement
  (with-temporary-store (store path)
    (values path)
    (flet ((create (name)
             (gr8s.resources::create-core-resource store "namespaces"
               (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" name)) nil))
           (sample (metric file)
             (datastore-file-metric-value (gr8s.server::datastore-file-metrics-text store) metric file)))
      (create "file-metrics-first")
      (is (plusp (sample "gr8s_datastore_file_size_bytes" "core_checkpoint")))
      (create "file-metrics-second")
      (let ((first-size (sample "gr8s_datastore_file_size_bytes" "core_journal")))
        (is (plusp first-size))
        (create "file-metrics-third")
        (is (> (sample "gr8s_datastore_file_size_bytes" "core_journal") first-size)))
      (setf (gr8s.store::pod-store-core-checkpoint-needed store) t)
      (create "file-metrics-fourth")
      (is (= 0 (sample "gr8s_datastore_file_present" "core_journal")))
      (is (= 1 (sample "gr8s_datastore_file_stats_available" "core_journal")))
      (is (null (sample "gr8s_datastore_file_size_bytes" "core_journal"))))))

(test datastore-file-metrics-use-selected-application-root-and-stable-raft-root
  (with-temporary-store (store path)
    (gr8s.resources::create-core-resource store "namespaces"
      (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "old-root")) nil)
    (let ((old-bytes (sb-posix:stat-size
                       (sb-posix:stat (namestring (gr8s.resources::core-resource-state-path store)))))
          (wal (merge-pathnames "raft/control-plane.log" path)))
      (ensure-directories-exist wal)
      (with-open-file (stream wal :direction :output :if-does-not-exist :create)
        (write-string "RAFT" stream))
      (let ((staged (make-test-generation-store path)))
        (declare (special *test-store-generation-id*))
        (setf (gr8s.store::pod-store-core-checkpoint-needed staged) t)
        (gr8s.resources::create-core-resource staged "namespaces"
          (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "new-root-with-different-checkpoint-size")) nil)
        (gr8s.store::save-consensus-pod-revision-unlocked staged)
        (finish-test-generation path)
        (gr8s.store::publish-store-generation path *test-store-generation-id*)
        (setf store (gr8s.store::open-store path)))
      (let ((revision (gr8s.store::pod-store-resource-revision store)))
        (gr8s.store::quiesce-store-access store)
        (unwind-protect
             (let ((text (gr8s.server::datastore-file-metrics-text store)))
               (is (> (datastore-file-metric-value text "gr8s_datastore_file_size_bytes" "core_checkpoint")
                      old-bytes))
               (is (= 4 (datastore-file-metric-value text "gr8s_datastore_file_size_bytes" "raft_wal")))
               (is (= revision (gr8s.store::pod-store-resource-revision store)))
               (is-false (search (namestring path) text))
               (is-false (search "new-root" text)))
          (gr8s.store::resume-store-access store))))))

(test datastore-file-metrics-distinguish-missing-files-from-invalid-file-types
  (with-temporary-store (store path)
    (ensure-directories-exist (merge-pathnames "objects/state.json/" path))
    (let ((text (gr8s.server::datastore-file-metrics-text store)))
      (is (= 0 (datastore-file-metric-value text "gr8s_datastore_file_stats_available" "core_checkpoint")))
      (is (null (datastore-file-metric-value text "gr8s_datastore_file_present" "core_checkpoint")))
      (is (null (datastore-file-metric-value text "gr8s_datastore_file_size_bytes" "core_checkpoint")))
      (is (= 1 (datastore-file-metric-value text "gr8s_datastore_file_stats_available" "raft_wal")))
      (is (= 0 (datastore-file-metric-value text "gr8s_datastore_file_present" "raft_wal")))
      (is (null (datastore-file-metric-value text "gr8s_datastore_file_size_bytes" "raft_wal")))))
  (is (equal "" (gr8s.server::datastore-file-metrics-text))))

(test workload-generation-metrics-count-observation-lag-with-fixed-kinds
  (with-temporary-store (store path)
    (bt:with-lock-held ((gr8s.store::pod-store-lock store))
      (flet ((put (kind name desired observed)
               (setf (gethash (gr8s.resources::core-resource-key kind "private-namespace" name)
                              (gr8s.store::pod-store-resources store))
                     (gr8s.resources::core-object
                      "metadata" (gr8s.resources::core-object "name" name "generation" desired)
                      "spec" (gr8s.resources::core-object "payload" "private-payload")
                      "status" (gr8s.resources::core-object "observedGeneration" observed "readyReplicas" 0)))))
        (put "deployments" "private-behind" 3 2)
        (put "deployments" "private-observed-not-ready" 3 3)
        (put "statefulsets" "private-unobserved" 2 'null)))
    (let ((revision (gr8s.store::pod-store-resource-revision store)))
      (gr8s.store::quiesce-store-access store)
      (unwind-protect
           (let ((text (gr8s.server::workload-generation-metrics-text store)))
             (is (search "gr8s_workload_objects{kind=\"deployments\"} 2" text))
             (is (search "gr8s_workload_generation_lag_objects{kind=\"deployments\"} 1" text))
             (is (search "gr8s_workload_generation_lag_objects{kind=\"statefulsets\"} 1" text))
             (is (search "gr8s_workload_objects{kind=\"daemonsets\"} 0" text))
             (is-false (search "private-" text))
             (is-false (search (namestring path) text))
             (is (= revision (gr8s.store::pod-store-resource-revision store))))
        (gr8s.store::resume-store-access store))))
  (is (equal "" (gr8s.server::workload-generation-metrics-text))))

(test real-api-exposes-controller-pass-provider
  (with-temporary-store (store path)
    (values path)
    (let ((worker (gr8s.server::make-reconciliation-worker
                   :reconciler (make-reconciler store (make-fake-runtime))))
          (server nil))
      (gr8s.server::call-with-reconciliation-metrics worker (lambda () :completed))
      (unwind-protect
           (progn
             (setf server (start-http-test-server
                           :store store :runtime (make-fake-runtime)
                           :control-plane-metrics-fn
                           (lambda () (gr8s.server::reconciliation-worker-metrics-text worker))))
             (multiple-value-bind (body code) (apiserver-metrics-request "/metrics")
               (is (= 200 code))
               (is (search "gr8s_reconciliation_completed_total 1" body))
               (is (search "gr8s_reconciliation_in_flight 0" body))))
        (when server (stop-server server))))))

(defun apiserver-metrics-request (path &rest options)
  "Call the real listener on its kernel-assigned port, returning the body as text and the status."
  (multiple-value-bind (body code)
      (apply #'drakma:http-request (format nil "http://127.0.0.1:~D~A" *http-test-port* path) :proxy nil :redirect nil options)
    (values (if (stringp body) body (trivial-utf-8:utf-8-bytes-to-string body)) code)))

(test apiserver-requests-are-counted-as-upstream-labels-them
  (with-temporary-store (store path)
    (values path)
    (let ((previous gr8s.apiserver::*apiserver-request-metrics*) (server nil))
      (setf gr8s.apiserver::*apiserver-request-metrics* (gr8s.apiserver::make-apiserver-request-metrics))
      (unwind-protect
           (progn
             (setf server (start-http-test-server :store store :runtime (make-fake-runtime)))
             (gr8s.resources::create-core-resource store "namespaces" (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "alpha")) nil)
             (apiserver-metrics-request "/api/v1/namespaces/alpha/configmaps")
             (apiserver-metrics-request "/api/v1/namespaces/alpha/configmaps" :method :post :content-type "application/json"
                                        :content "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"one\"}}")
             (apiserver-metrics-request "/api/v1/namespaces/alpha/configmaps/one")
             (apiserver-metrics-request "/api/v1/namespaces/alpha/configmaps/two")
             (apiserver-metrics-request "/api/v1/namespaces/alpha/configmaps/one?dryRun=All" :method :delete)
             (apiserver-metrics-request "/api/v1/namespaces/alpha/configmaps/one?fieldManager=t" :method :patch
                                        :content-type "application/apply-patch+yaml"
                                        :content "{\"apiVersion\":\"v1\",\"kind\":\"ConfigMap\",\"metadata\":{\"name\":\"one\"},\"data\":{\"a\":\"b\"}}")
             (apiserver-metrics-request "/api/v1/configmaps")
             (apiserver-metrics-request "/api/v1/namespaces/alpha/configmaps?watch=true&timeoutSeconds=1")
             ;; None of these reach a resource handler.
             (apiserver-metrics-request "/version")
             (apiserver-metrics-request "/api/v1")
             (apiserver-metrics-request "/no/such/route")
             (let ((text (apiserver-metrics-request "/metrics")))
               (flet ((counted (labels) (search (format nil "apiserver_request_total{~A" labels) text)))
                 (is (counted "code=\"200\",component=\"apiserver\",dry_run=\"\",group=\"\",resource=\"configmaps\",scope=\"namespace\",subresource=\"\",verb=\"LIST\",version=\"v1\"} 1"))
                 (is (counted "code=\"201\",component=\"apiserver\",dry_run=\"\",group=\"\",resource=\"configmaps\",scope=\"resource\",subresource=\"\",verb=\"POST\",version=\"v1\"} 1"))
                 (is (counted "code=\"200\",component=\"apiserver\",dry_run=\"\",group=\"\",resource=\"configmaps\",scope=\"resource\",subresource=\"\",verb=\"GET\",version=\"v1\"} 1"))
                 (is (counted "code=\"404\",component=\"apiserver\",dry_run=\"\",group=\"\",resource=\"configmaps\",scope=\"resource\",subresource=\"\",verb=\"GET\",version=\"v1\"} 1"))
                 (is (counted "code=\"200\",component=\"apiserver\",dry_run=\"All\",group=\"\",resource=\"configmaps\",scope=\"resource\",subresource=\"\",verb=\"DELETE\",version=\"v1\"} 1"))
                 (is (search ",component=\"apiserver\",dry_run=\"\",group=\"\",resource=\"configmaps\",scope=\"resource\",subresource=\"\",verb=\"APPLY\",version=\"v1\"} 1" text))
                 (is (counted "code=\"200\",component=\"apiserver\",dry_run=\"\",group=\"\",resource=\"configmaps\",scope=\"cluster\",subresource=\"\",verb=\"LIST\",version=\"v1\"} 1"))
                 (is (counted "code=\"200\",component=\"apiserver\",dry_run=\"\",group=\"\",resource=\"configmaps\",scope=\"namespace\",subresource=\"\",verb=\"WATCH\",version=\"v1\"} 1")))
               (is (= 8 (count-matches "^apiserver_request_total\\{" text)))
               (is (search "# TYPE apiserver_request_duration_seconds histogram" text))
               (is (search "apiserver_request_duration_seconds_bucket{component=\"apiserver\",dry_run=\"\",group=\"\",resource=\"configmaps\",scope=\"namespace\",subresource=\"\",verb=\"LIST\",version=\"v1\",le=\"+Inf\"} 1" text))
               (is (search "le=\"0.005\"" text))
               (is (search "le=\"60\"" text))
               (is (search "apiserver_request_sli_duration_seconds_bucket{component=\"apiserver\",group=\"\",resource=\"configmaps\",scope=\"namespace\",subresource=\"\",verb=\"LIST\",version=\"v1\",le=\"0.05\"}" text))
               ;; The finished watch was long-running while it lasted.
               (is (search "apiserver_longrunning_requests{component=\"apiserver\",group=\"\",resource=\"configmaps\",scope=\"namespace\",subresource=\"\",verb=\"WATCH\",version=\"v1\"} 0" text))
               (is (search "apiserver_current_inflight_requests{request_kind=\"mutating\"}" text))
               (is (search "# TYPE process_resident_memory_bytes gauge" text))
               ;; The GET and its 404 share one latency series.
               (is (search "apiserver_request_duration_seconds_count{component=\"apiserver\",dry_run=\"\",group=\"\",resource=\"configmaps\",scope=\"resource\",subresource=\"\",verb=\"GET\",version=\"v1\"} 2" text))))
        (setf gr8s.apiserver::*apiserver-request-metrics* previous)
        (when server (stop-server server))))))

(defun count-matches (regex text)
  "Count the lines of TEXT matching REGEX."
  (count-if (lambda (line) (cl-ppcre:scan regex line)) (uiop:split-string text :separator '(#\Newline))))

(test apiserver-request-series-are-bounded
  (let ((metrics (gr8s.apiserver::make-apiserver-request-metrics))
        (gr8s.apiserver::+apiserver-request-series-limit+ 3))
    (loop for index below 10
          do (gr8s.apiserver::record-apiserver-request (list "GET" "" "" "v1" (format nil "r~D" index) "" "resource") 200 0.01
                                             :metrics metrics))
    (is (= 3 (hash-table-count (gr8s.apiserver::apiserver-request-metrics-counts metrics))))
    (is (= 3 (hash-table-count (gr8s.apiserver::apiserver-request-metrics-durations metrics))))
    ;; A known series keeps counting, and a 429 has no latency.
    (gr8s.apiserver::record-apiserver-request (list "GET" "" "" "v1" "r0" "" "resource") 200 nil :metrics metrics)
    (is (= 2 (gethash (list "GET" "" "" "v1" "r0" "" "resource" "200") (gr8s.apiserver::apiserver-request-metrics-counts metrics))))
    (is (= 1 (gr8s.kubelet::histogram-count
              (gethash (list "GET" "" "" "v1" "r0" "" "resource") (gr8s.apiserver::apiserver-request-metrics-durations metrics)))))
    ;; A dry run has no SLI series.
    (gr8s.apiserver::record-apiserver-request (list "DELETE" "All" "" "v1" "r0" "" "resource") 200 0.01 :metrics metrics)
    (is (null (gethash (list "DELETE" "" "v1" "r0" "" "resource") (gr8s.apiserver::apiserver-request-metrics-sli metrics))))))

(test inflight-watermark-is-the-last-seconds-maximum
  (let ((metrics (gr8s.apiserver::make-apiserver-request-metrics)))
    (gr8s.apiserver::note-inflight-change :mutating 1 :metrics metrics :now 100)
    (gr8s.apiserver::note-inflight-change :mutating 1 :metrics metrics :now 100)
    (gr8s.apiserver::note-inflight-change :mutating -1 :metrics metrics :now 100)
    (gr8s.apiserver::note-inflight-change :mutating -1 :metrics metrics :now 101)
    (is (= 2 (getf (gr8s.apiserver::apiserver-request-metrics-published metrics) :mutating)))
    (is (= 0 (getf (gr8s.apiserver::apiserver-request-metrics-inflight metrics) :mutating)))))

;; KEP-1693: a request for a deprecated API warns its client and sets
;; apiserver_requested_deprecated_apis, as upstream's handler does.
(test deprecated-api-requests-warn-and-are-counted
  (with-temporary-store (store path)
    (values path)
    (let ((previous gr8s.apiserver::*apiserver-request-metrics*) (server nil))
      (setf gr8s.apiserver::*apiserver-request-metrics* (gr8s.apiserver::make-apiserver-request-metrics))
      (unwind-protect
           (progn
             (setf server (start-http-test-server :store store :runtime (make-fake-runtime)))
             (gr8s.resources::create-core-resource store "namespaces" (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "alpha")) nil)
             (multiple-value-bind (body code headers)
                 (drakma:http-request (format nil "http://127.0.0.1:~D/apis/certificates.k8s.io/v1beta1/namespaces/alpha/podcertificaterequests"
                                              *http-test-port*)
                                      :proxy nil)
               (declare (ignore body))
               (is (= 200 code))
               (is (search "certificates.k8s.io/v1beta1 PodCertificateRequest is deprecated in v1.37+, unavailable in v1.40+"
                           (or (cdr (assoc :warning headers)) ""))))
             (apiserver-metrics-request "/api/v1/namespaces/alpha/configmaps")
             (let ((text (apiserver-metrics-request "/metrics")))
               (is (search "# TYPE apiserver_requested_deprecated_apis gauge" text))
               (is (search "apiserver_requested_deprecated_apis{group=\"certificates.k8s.io\",removed_release=\"1.40\",resource=\"podcertificaterequests\",subresource=\"\",version=\"v1beta1\"} 1" text))
               (is (= 1 (count-matches "^apiserver_requested_deprecated_apis\\{" text)))))
        (setf gr8s.apiserver::*apiserver-request-metrics* previous)
        (when server (stop-server server))))))
