;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
(in-package #:gr8s/tests)
(def-suite resource-manager :in gr8s)
(in-suite resource-manager)

(defun rm-test-topology (&key (memory (* 1024 1024 1024)) (second-node-cpus #(2 3)))
  (gr8s.resources::core-object "online" #(0 1 2 3) "cpus" (gr8s.resources::core-object)
    "nodes" (vector (gr8s.resources::core-object "id" 0 "cpus" #(0 1) "memory" memory
                                      "hugepages" (gr8s.resources::core-object "hugepages-2Mi" "0"))
                     (gr8s.resources::core-object "id" 1 "cpus" second-node-cpus "memory" memory
                                      "hugepages" (gr8s.resources::core-object "hugepages-2Mi" "67108864")))))

(defun rm-test-container (name cpu &optional (memory "32Mi") device)
  (let ((limits (gr8s.resources::core-object "cpu" cpu "memory" memory)))
    (when device (setf (gethash "devices.example.test/kvm" limits) "1"))
    (gr8s.resources::core-object "name" name "image" "busybox" "resources" (gr8s.resources::core-object "limits" limits))))

(defun rm-test-pod (name containers &optional init)
  (parse-pod (gr8s.resources::core-object "apiVersion" "v1" "kind" "Pod"
               "metadata" (gr8s.resources::core-object "name" name "uid" name)
               "spec" (gr8s.resources::core-object "containers" (coerce containers 'vector) "initContainers" (coerce init 'vector)))))

(defun test-resource-manager (path &rest options)
  (apply #'gr8s.kubelet::make-node-resource-manager path :policy "static"
         :topology (rm-test-topology) (append options (list :reserved-cpus "0"))))

(test cpu-set-parser-and-policy-validation
  (is (equal '(0 1 4 6 7) (gr8s.kubelet::parse-cpu-set "0-1,4,6-7")))
  (is (equal "0-1,4,6-7" (gr8s.kubelet::format-cpu-set '(7 1 6 4 0))))
  (dolist (input '("-1" "1-0" "0,0" "1-" "0,,2" "0-9999999"))
    (signals error (gr8s.kubelet::parse-cpu-set input)))
  (with-temporary-store (store path)
    (declare (ignore store))
    (signals error (gr8s.kubelet::make-node-resource-manager path :policy "static" :topology (rm-test-topology)))
    (signals error (test-resource-manager path :reserved-cpus "9"))))

(defun rm-smt-topology ()
  "Four cores with two threads each, numbered as Linux numbers them: core N is CPUs N and N+4."
  (let ((cpus (gr8s.resources::core-object)))
    (dotimes (cpu 8)
      (setf (gethash (write-to-string cpu) cpus) (gr8s.resources::core-object "node" 0 "core" (mod cpu 4) "socket" 0)))
    (gr8s.resources::core-object "online" #(0 1 2 3 4 5 6 7) "cpus" cpus
      "nodes" (vector (gr8s.resources::core-object "id" 0 "cpus" #(0 1 2 3 4 5 6 7) "memory" (* 1024 1024 1024)
                                                   "hugepages" (gr8s.resources::core-object "hugepages-2Mi" "0"))))))

;; KEP-4540: strict-cpu-reservation keeps shared containers off the reserved CPUs too.
(test strict-cpu-reservation-keeps-shared-containers-off-reserved-cpus
  (with-temporary-store (store path)
    (declare (ignore store))
    (flet ((shared-cpus (&rest options)
             (let* ((manager (apply #'test-resource-manager
                                    (ensure-directories-exist (merge-pathnames (format nil "m~D/" (length options)) path))
                                    options))
                    (container (gr8s.resources::core-object "name" "main" "image" "busybox"))
                    (pod (rm-test-pod (format nil "pod-~D" (length options)) (list container))))
               (gr8s.kubelet::prepare-node-pod-resources manager pod)
               (gr8s.kubelet::parse-cpu-set
                (gr8s.cri.v1::cpuset-cpus (gr8s.kubelet::node-container-resources manager pod container))))))
      ;; The tests' manager reserves CPU 0.
      (is (member 0 (shared-cpus)))
      (is (not (member 0 (shared-cpus :policy-options '("strict-cpu-reservation")))))))
  (signals error (gr8s.kubelet::make-node-resource-manager #p"/nonexistent/" :policy "none"
                                                          :policy-options '("strict-cpu-reservation"))))

(test exclusive-cpus-take-whole-cores-and-full-pcpus-only-refuses-a-split
  ;; KEP-2625 and upstream's static policy: siblings go together, so a dedicated container
  ;; doesn't share a physical core with another; full-pcpus-only refuses a request that would.
  (with-temporary-store (store path)
    (declare (ignore store))
    (flet ((manager (&rest options)
             (apply #'gr8s.kubelet::make-node-resource-manager path :policy "static"
                    :topology (rm-smt-topology) :reserved-cpus "0,4" options))
           (cpus-of (manager pod)
             (coerce (gethash "cpus" (gethash (pod-uid pod) (gr8s.kubelet::node-resource-manager-allocations manager))) 'list)))
      (let ((manager (manager)) (pod (rm-test-pod "pair" (list (rm-test-container "main" "2")))))
        (gr8s.kubelet::prepare-node-pod-resources manager pod)
        (is (equal '(1 5) (cpus-of manager pod)))
        (gr8s.kubelet::release-node-pod-resources manager pod))
      (let ((manager (manager :policy-options '("full-pcpus-only"))))
        (handler-case (progn (gr8s.kubelet::prepare-node-pod-resources
                              manager (rm-test-pod "odd" (list (rm-test-container "main" "3"))))
                             (fail "an odd CPU count was admitted under full-pcpus-only"))
          (gr8s.runtime::resource-admission-error (condition)
            (is (search "SMT Alignment Error" (princ-to-string condition)))))
        (let ((pod (rm-test-pod "four" (list (rm-test-container "main" "4")))))
          (gr8s.kubelet::prepare-node-pod-resources manager pod)
          (is (equal '(1 2 5 6) (cpus-of manager pod)))))
      (signals error (gr8s.kubelet::make-node-resource-manager path :policy "none" :topology (rm-smt-topology)
                                                               :policy-options '("full-pcpus-only"))))))

(test dedicated-cpus-are-exclusive-persistent-and-released
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((manager (test-resource-manager path))
           (pod (rm-test-pod "first" (list (rm-test-container "main" "2"))))
           (other (rm-test-pod "second" (list (rm-test-container "main" "2"))))
           (container (first (gr8s.kubelet::resource-pod-containers pod))))
      (gr8s.kubelet::prepare-node-pod-resources manager pod)
      (is (equal '(1 2) (coerce (gethash "cpus" (gethash (pod-uid pod) (gr8s.kubelet::node-resource-manager-allocations manager))) 'list)))
      (is (equal '(0 3) (gr8s.kubelet::resource-shared-cpus manager)))
      (is (equal "1-2" (gr8s.cri.v1::cpuset-cpus (gr8s.kubelet::node-container-resources manager pod container))))
      (signals gr8s.runtime::resource-admission-error (gr8s.kubelet::prepare-node-pod-resources manager other))
      (let ((restored (test-resource-manager path)))
        (is (equal '(0 3) (gr8s.kubelet::resource-shared-cpus restored)))
        (gr8s.kubelet::prepare-node-pod-resources restored pod)
        (is (equal "1-2" (gr8s.cri.v1::cpuset-cpus (gr8s.kubelet::node-container-resources restored pod container))))
        (gr8s.kubelet::release-node-pod-resources restored pod)
        (gr8s.kubelet::prepare-node-pod-resources restored other)
        (is (equal '(0 3) (gr8s.kubelet::resource-shared-cpus restored))))
      (signals error (test-resource-manager path :topology-policy "single-numa-node")))))

(test ordinary-init-cpus-are-reused-while-sidecars-remain-exclusive
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((manager (test-resource-manager path))
           (sidecar (rm-test-container "sidecar" "1"))
           (init (rm-test-container "init" "2"))
           (app (rm-test-container "app" "2")))
      (setf (gethash "restartPolicy" sidecar) "Always")
      (let* ((pod (rm-test-pod "init" (list app) (list sidecar init)))
             (plan (gr8s.kubelet::plan-node-pod-resources manager pod))
             (allocations (gethash "containers" plan)))
        (is (= 3 (length (gethash "cpus" plan))))
        (is (equalp (gethash "cpus" (gethash "init" allocations)) (gethash "cpus" (gethash "app" allocations))))
        (is-false (intersection (coerce (gethash "cpus" (gethash "sidecar" allocations)) 'list)
                                (coerce (gethash "cpus" (gethash "app" allocations)) 'list)))))))

(test numa-devices-cpus-memory-and-hugepages-share-one-affinity
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((devices (gr8s.kubelet::make-device-plugin-manager path))
           (manager (test-resource-manager path :devices devices :topology-policy "single-numa-node"))
           (container (rm-test-container "main" "2" "32Mi" t))
           (plugin (gr8s.kubelet::make-device-plugin :resource "devices.example.test/kvm" :endpoint "/fixture.sock")))
      (setf (gr8s.kubelet::device-plugin-devices plugin)
            (list (plugin-wire "DEVICE" :id "wrong" :health "Healthy" :topology (plugin-wire "TOPOLOGY-INFO" :nodes (list (plugin-wire "NUMA-NODE" :id 0))))
                  (plugin-wire "DEVICE" :id "right" :health "Healthy" :topology (plugin-wire "TOPOLOGY-INFO" :nodes (list (plugin-wire "NUMA-NODE" :id 1)))))
            (gethash "devices.example.test/kvm" (gr8s.kubelet::device-plugin-manager-plugins devices)) plugin)
      (setf (gethash "hugepages-2Mi" (gethash "limits" (gethash "resources" container))) "4Mi")
      (let* ((pod (rm-test-pod "numa" (list container))))
        (gr8s.kubelet::prepare-node-pod-resources manager pod)
        (let* ((config (gr8s.kubelet::node-container-resources manager pod container))
               (allocation (gethash "devices.example.test/kvm" (gethash "main" (gethash (pod-uid pod) (gr8s.kubelet::device-plugin-manager-allocations devices))))))
          (is (equal "2-3" (gr8s.cri.v1::cpuset-cpus config)))
          (is (equal "1" (gr8s.cri.v1::cpuset-mems config)))
          (is (equalp #("right") (gethash "ids" allocation)))
          (is (= (* 4 1024 1024) (gethash "hugepages-2Mi" (gethash "memory" (gethash (pod-uid pod) (gr8s.kubelet::node-resource-manager-allocations manager)))))))))))

;; KEP-1769: only Guaranteed Pods are pinned to a NUMA node; others keep device alignment alone.
(test only-guaranteed-pods-are-pinned-to-a-numa-node
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((devices (gr8s.kubelet::make-device-plugin-manager path))
           (manager (test-resource-manager path :devices devices :topology-policy "single-numa-node"))
           (plugin (gr8s.kubelet::make-device-plugin :resource "devices.example.test/kvm" :endpoint "/fixture.sock")))
      (setf (gr8s.kubelet::device-plugin-devices plugin)
            (list (plugin-wire "DEVICE" :id "far" :health "Healthy" :topology (plugin-wire "TOPOLOGY-INFO" :nodes (list (plugin-wire "NUMA-NODE" :id 1)))))
            (gethash "devices.example.test/kvm" (gr8s.kubelet::device-plugin-manager-plugins devices)) plugin)
      (flet ((plan (pod) (gethash (pod-uid pod) (gr8s.kubelet::node-resource-manager-allocations manager))))
        ;; A BestEffort Pod gets no NUMA node, no reserved memory and no memory affinity.
        (let* ((container (gr8s.resources::core-object "name" "main" "image" "busybox"))
               (pod (rm-test-pod "besteffort" (list container))))
          (gr8s.kubelet::prepare-node-pod-resources manager pod)
          (is (null (gethash "node" (plan pod))))
          (is (zerop (hash-table-count (gethash "memory" (plan pod)))))
          (is (equal "" (gr8s.cri.v1::cpuset-mems (gr8s.kubelet::node-container-resources manager pod container)))))
        ;; A Burstable Pod with a device is aligned to that device's node, but not confined to it.
        (let* ((container (gr8s.resources::core-object
                           "name" "main" "image" "busybox"
                           "resources" (gr8s.resources::core-object
                                        "requests" (gr8s.resources::core-object "cpu" "500m" "memory" "16Mi"
                                                                                "devices.example.test/kvm" "1")
                                        "limits" (gr8s.resources::core-object "devices.example.test/kvm" "1"))))
               (pod (rm-test-pod "burstable" (list container))))
          (gr8s.kubelet::prepare-node-pod-resources manager pod)
          (is (eql 1 (gethash "node" (plan pod))))
          (is (zerop (hash-table-count (gethash "memory" (plan pod)))))
          (is (equal "" (gr8s.cri.v1::cpuset-mems (gr8s.kubelet::node-container-resources manager pod container)))))))))

(test disjoint-provider-hints-are-rejected-without-reservations
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((devices (gr8s.kubelet::make-device-plugin-manager path))
           (manager (test-resource-manager path :devices devices :topology-policy "single-numa-node"))
           (pod (rm-test-pod "disjoint" (list (rm-test-container "main" "2" "32Mi" t)))))
      (setf (gethash "devices.example.test/kvm" (gr8s.kubelet::device-plugin-manager-plugins devices))
            (gr8s.kubelet::make-device-plugin :resource "devices.example.test/kvm"
              :devices (list (plugin-wire "DEVICE" :id "local0" :health "Healthy"
                              :topology (plugin-wire "TOPOLOGY-INFO" :nodes (list (plugin-wire "NUMA-NODE" :id 0)))))))
      (signals gr8s.runtime::resource-admission-error (gr8s.kubelet::prepare-node-pod-resources manager pod))
      (is (= 0 (hash-table-count (gr8s.kubelet::node-resource-manager-allocations manager))))
      (is (= 0 (hash-table-count (gr8s.kubelet::device-plugin-manager-allocations devices)))))))

(test podresources-reflects-real-reservations-and-allocatable-includes-assigned
  (with-temporary-store (store path)
    (let* ((manager (test-resource-manager path :store store :topology-policy "single-numa-node"))
           (pod (create-pod store (rm-test-pod "reported" (list (rm-test-container "main" "2"))))))
      (gr8s.kubelet::prepare-node-pod-resources manager pod)
      (let* ((all (gr8s.kubelet::podresources-list manager nil))
             (reported (first (gr8s.podresources.v1::pod-resources all)))
             (container (first (gr8s.podresources.v1::containers reported)))
             (allocatable (gr8s.kubelet::podresources-allocatable manager)))
        (is (equal "reported" (gr8s.podresources.v1::name reported)))
        (is (equal '(2 3) (gr8s.podresources.v1::cpu-ids container)))
        (is (equal '(1 2 3) (gr8s.podresources.v1::cpu-ids allocatable)))
        (is (= (* 32 1024 1024) (gr8s.podresources.v1::size (first (gr8s.podresources.v1::memory container)))))
        (let* ((memory (first (gr8s.podresources.v1::memory container)))
               (node (first (gr8s.podresources.v1::nodes (gr8s.podresources.v1::topology memory)))))
          (is (= 1 (gr8s.podresources.v1::id node))))))))

;; KEP-3695: Get refuses a terminated Pod, as List skips it.
(test podresources-get-refuses-a-terminated-pod
  (with-temporary-store (store path)
    (let* ((manager (test-resource-manager path :store store))
           (pod (create-pod store (rm-test-pod "finished" (list (rm-test-container "main" "2")))))
           (request (make-instance 'gr8s.podresources.v1::get-pod-resources-request
                                   :pod-name "finished" :pod-namespace "default")))
      (is-true (gr8s.kubelet::podresources-get manager nil request))
      (gr8s.store::with-store-lock (store)
        (setf (gethash (pod-uid pod) (gr8s.store::pod-store-pod-observed-statuses store))
              (gr8s.resources::core-object "phase" "Succeeded")))
      (let ((condition (handler-case (progn (gr8s.kubelet::podresources-get manager nil request) nil)
                         (ag-grpc:grpc-status-error (condition) condition))))
        (is-true condition)
        (is (search "is terminated" (princ-to-string condition)))))))

(test podresources-unix-endpoint-uses-standard-status-and-stops-with-open-client
  (with-temporary-store (store path)
    (let* ((manager (test-resource-manager path :store store))
           (socket (merge-pathnames "pod-resources/kubelet.sock" path))
           (server (gr8s.kubelet::start-podresources-server manager nil :path socket))
           (channel (gr8s.protocol::make-unix-grpc-channel (namestring socket) :timeout 5)))
      ;; The server's threads count into the global table.
      (bt:with-lock-held (gr8s.kubelet::*podresources-endpoint-counts-lock*)
        (clrhash gr8s.kubelet::*podresources-endpoint-counts*))
      (unwind-protect
           (progn
             (is (= #o600 (logand #o777 (sb-posix:stat-mode (sb-posix:stat socket)))))
             (let ((list (ag-grpc:call-unary channel "/v1.PodResourcesLister/List"
                           (make-instance 'gr8s.podresources.v1::list-pod-resources-request)
                           :response-type 'gr8s.podresources.v1::list-pod-resources-response :timeout 5))
                   (get (handler-case
                            (ag-grpc:call-unary channel "/v1.PodResourcesLister/Get"
                              (make-instance 'gr8s.podresources.v1::get-pod-resources-request :pod-name "missing" :pod-namespace "default")
                              :response-type 'gr8s.podresources.v1::get-pod-resources-response :timeout 5)
                          (ag-grpc:grpc-status-error (error) (ag-grpc:grpc-status-error-code error)))))
               (is (= 0 (ag-grpc:call-status list)))
               (is (= 5 get)))
             ;; KEP-3695: each call counts as a request, and the failed Get as an error.
             (let ((text (gr8s.kubelet::podresources-metrics-text)))
               (is (search (format nil "kubelet_pod_resources_endpoint_requests_total{server_api_version=\"v1\"} 2~%") text))
               (is (search (format nil "kubelet_pod_resources_endpoint_requests_list{server_api_version=\"v1\"} 1~%") text))
               (is (search (format nil "kubelet_pod_resources_endpoint_requests_get{server_api_version=\"v1\"} 1~%") text))
               (is (search (format nil "kubelet_pod_resources_endpoint_errors_get{server_api_version=\"v1\"} 1~%") text))
               (is (search "# TYPE kubelet_pod_resources_endpoint_errors_get counter" text))
               (is-false (search "errors_list" text))
               (is-false (search "get_allocatable" text)))
             (gr8s.kubelet::stop-local-resource-server server)
             (is-false (probe-file socket))
             (is-false (gr8s.kubelet::local-resource-server-workers server)))
        (ag-grpc:channel-close channel)
        (gr8s.kubelet::stop-local-resource-server server)))))

(test corrupt-overlapping-checkpoint-is-rejected
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((manager (test-resource-manager path))
           (pod (rm-test-pod "original" (list (rm-test-container "main" "1")))))
      (gr8s.kubelet::prepare-node-pod-resources manager pod)
      (setf (gethash "overlapping" (gr8s.kubelet::node-resource-manager-allocations manager))
            (gr8s.resources::copy-core-object (gethash (pod-uid pod) (gr8s.kubelet::node-resource-manager-allocations manager))))
      (gr8s.kubelet::save-node-resource-checkpoint manager)
      (signals error (test-resource-manager path)))))

(test pod-level-shared-cpus-are-confined-without-being-reported-exclusive-to-each-container
  (with-temporary-store (store path)
    (let* ((manager (test-resource-manager path :store store))
           (container (rm-test-container "exclusive" "1"))
           (object (pod-to-object (rm-test-pod "budget" (list container (gr8s.resources::core-object "name" "shared" "image" "busybox")))))
           (spec (gethash "spec" object)))
      (setf (gethash "resources" spec)
            (gr8s.resources::core-object "limits" (gr8s.resources::core-object "cpu" "3" "memory" "128Mi")
                              "requests" (gr8s.resources::core-object "cpu" "3" "memory" "128Mi")))
      (let ((pod (create-pod store (parse-pod object))))
        (gr8s.kubelet::prepare-node-pod-resources manager pod)
        (let* ((report (gr8s.kubelet::podresources-pod manager nil pod))
               (exclusive (first (gr8s.podresources.v1::containers report)))
               (shared (second (gr8s.podresources.v1::containers report)))
               (config (gr8s.kubelet::node-container-resources manager pod (second (gr8s.kubelet::resource-pod-containers pod)))))
          (is (equal '(1 2 3) (gr8s.podresources.v1::cpu-ids report)))
          (is (equal '(1) (gr8s.podresources.v1::cpu-ids exclusive)))
          (is-false (gr8s.podresources.v1::cpu-ids shared))
          (is (equal "2-3" (gr8s.cri.v1::cpuset-cpus config))))))))

(test plugin-registration-after-admission-cannot-bypass-the-numa-affinity
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((devices (gr8s.kubelet::make-device-plugin-manager path))
           (manager (test-resource-manager path :devices devices :topology-policy "single-numa-node"))
           (pod (rm-test-pod "late" (list (rm-test-container "main" "1" "32Mi" t)))))
      (gr8s.kubelet::prepare-node-pod-resources manager pod)
      ;; The Pod chose node 0 before a plugin appeared for its opaque resource.
      (setf (gethash "devices.example.test/kvm" (gr8s.kubelet::device-plugin-manager-plugins devices))
            (gr8s.kubelet::make-device-plugin :resource "devices.example.test/kvm" :endpoint "/fixture.sock"
              :devices (list (plugin-wire "DEVICE" :id "wrong-node" :health "Healthy"
                              :topology (plugin-wire "TOPOLOGY-INFO" :nodes (list (plugin-wire "NUMA-NODE" :id 1)))))))
      (signals gr8s.runtime::runtime-error
        (gr8s.kubelet::node-pod-device-config manager pod (first (gr8s.kubelet::resource-pod-containers pod)))))))

(test debug-containers-share-their-targets-dedicated-affinity
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((manager (test-resource-manager path :topology-policy "single-numa-node"))
           (pod (rm-test-pod "debug" (list (rm-test-container "main" "2"))))
           (debug (gr8s.resources::core-object "name" "debug" "image" "busybox" "targetContainerName" "main")))
      (setf (gethash "ephemeralContainers" (gethash "spec" (pod-to-object pod))) (vector debug))
      (gr8s.kubelet::prepare-node-pod-resources manager pod)
      (let ((config (gr8s.kubelet::node-container-resources manager pod debug))
            (report (gr8s.kubelet::podresources-pod manager nil pod)))
        (is (equal "2-3" (gr8s.cri.v1::cpuset-cpus config)))
        (is (equal "1" (gr8s.cri.v1::cpuset-mems config)))
        (is (= 1 (length (gr8s.podresources.v1::containers report))))))))

(defun podresources-dra-fixture (store path)
  "Model the durable records produced by a successful DRA Prepare for this UID."
  (let* ((pod (create-pod store (rm-test-pod "dra-report" (list (rm-test-container "main" "1")))))
         (spec (gethash "spec" (pod-to-object pod)))
         (container (aref (gethash "containers" spec) 0))
         (dra (gr8s.kubelet::make-dra-manager store path))
         (prepared (gr8s.kubelet::make-dra-prepared-claim :namespace "default" :name "allocated-claim" :uid "claim-uid")))
    (setf (gethash "resourceClaims" spec) (vector (gr8s.resources::core-object "name" "gpu" "resourceClaimName" "allocated-claim"))
          (gethash "claims" (gethash "resources" container)) (vector (gr8s.resources::core-object "name" "gpu" "request" "selected"))
          (gethash "driver.example.test" (gr8s.kubelet::dra-prepared-claim-driver-devices prepared))
          (list (make-instance 'gr8s.dra.v1::device :request-names '("selected/subrequest") :pool-name "pool-a"
                                                   :device-name "gpu0" :share-id "share-0" :cdi-device-ids '("vendor.test/gpu=0"))
                (make-instance 'gr8s.dra.v1::device :request-names '("unrelated") :pool-name "pool-a" :device-name "gpu1"))
          (gethash (gr8s.resources::core-resource-key "resourceclaims" "default" "allocated-claim") (gr8s.kubelet::dra-manager-claims dra)) prepared)
    (values pod dra prepared container)))

(test dra-reporting-requires-preparation-for-this-pod-and-filters-request-scopes
  (with-temporary-store (store path)
    (multiple-value-bind (pod dra prepared container) (podresources-dra-fixture store path)
      (is-false (gr8s.kubelet::podresources-dynamic-resources dra pod container))
      (setf (gethash (pod-uid pod) (gr8s.kubelet::dra-prepared-claim-pod-uids prepared)) t)
      (let* ((resources (gr8s.kubelet::podresources-dynamic-resources dra pod container))
             (claim (first resources)) (devices (gr8s.podresources.v1::claim-resources claim)) (device (first devices)))
        (is (= 1 (length resources)))
        (is (equal "allocated-claim" (gr8s.podresources.v1::claim-name claim)))
        (is (= 1 (length devices)))
        (is (equal "driver.example.test" (gr8s.podresources.v1::driver-name device)))
        (is (equal "pool-a" (gr8s.podresources.v1::pool-name device)))
        (is (equal "gpu0" (gr8s.podresources.v1::device-name device)))
        (is (equal "share-0" (gr8s.podresources.v1::share-id device)))
        (is (equal "vendor.test/gpu=0" (gr8s.podresources.v1::name (first (gr8s.podresources.v1::cdi-devices device)))))))))

(test independent-upstream-client-decodes-dra-podresources
  (if (not (probe-file #P"build/resource-management/resource-probe"))
      (skip "Build scripts/resource-probe for the independent upstream gRPC check")
  (with-temporary-store (store path)
    (multiple-value-bind (pod dra prepared container) (podresources-dra-fixture store path)
      (declare (ignore container))
      (setf (gethash (pod-uid pod) (gr8s.kubelet::dra-prepared-claim-pod-uids prepared)) t)
      (let* ((manager (test-resource-manager path :store store))
             (socket (merge-pathnames "pod-resources/kubelet.sock" path))
             (server (gr8s.kubelet::start-podresources-server manager dra :path socket)))
        (unwind-protect
             (let* ((text (uiop:run-program (list (namestring (truename "build/resource-management/resource-probe"))
                                                  "-socket" (namestring socket) "-name" (pod-name pod)) :output :string :error-output :string))
                    (report (com.inuoe.jzon:parse text))
                    (reported (gethash "pod_resources" (gethash "get" report)))
                    (claim (aref (gethash "dynamic_resources" (aref (gethash "containers" reported) 0)) 0))
                    (device (aref (gethash "claim_resources" claim) 0)))
               (is (equal "NotFound" (gethash "notFoundCode" report)))
               (is (equal "allocated-claim" (gethash "claim_name" claim)))
               (is (equal "gpu0" (gethash "device_name" device)))
               (is (equal "share-0" (gethash "share_id" device)))
               (is (equal "vendor.test/gpu=0" (gethash "name" (aref (gethash "cdi_devices" device) 0)))))
          (gr8s.kubelet::stop-local-resource-server server)))))))

(test affinity-update-tolerates-exit-races-but-fails-closed-for-live-or-unobservable-containers
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((runtime (gr8s.runtime.containerd::make-containerd-runtime :socket-path "/fixture.sock"))
           (manager (test-resource-manager path :runtime runtime))
           (pod (rm-test-pod "exiting" (list (rm-test-container "main" "1"))))
           (container (first (gr8s.kubelet::resource-pod-containers pod)))
           (state gr8s.cri.v1::+containerstate-container_exited+))
      (gr8s.kubelet::prepare-node-pod-resources manager pod)
      (with-replaced-functions
          ((gr8s.kubelet::cri-update-container-resources (lambda (&rest args) (declare (ignore args)) (error "update failed")))
           (gr8s.kubelet::cri-container-status
             (lambda (&rest args)
               (declare (ignore args))
               (if state (gr8s.runtime.containerd::make-cri-container-info :id "fixture-id" :state state)
                   (error "status unavailable")))))
        (finishes (gr8s.kubelet::update-node-container-affinity manager pod container "fixture-id"))
        (setf state gr8s.cri.v1::+containerstate-container_running+)
        (signals error (gr8s.kubelet::update-node-container-affinity manager pod container "fixture-id"))
        (setf state nil)
        (signals error (gr8s.kubelet::update-node-container-affinity manager pod container "fixture-id"))))))

(test admission-reclaims-a-completed-pods-cpus-without-waiting-for-the-periodic-pass
  (with-temporary-store (store path)
    (let* ((old (create-pod store (rm-test-pod "completed" (list (rm-test-container "main" "2")))))
           (new (create-pod store (rm-test-pod "next" (list (rm-test-container "main" "2")))))
           (runtime (gr8s.runtime.containerd::make-containerd-runtime :socket-path "/fixture.sock"))
           (manager (test-resource-manager path :runtime runtime :store store)))
      (with-replaced-functions
          ((gr8s.kubelet::containerd-owned-sandbox
             (lambda (ignored uid) (declare (ignore ignored))
               (when (equal uid (pod-uid old)) (gr8s.runtime.containerd::make-cri-pod-sandbox-info :id "old"))))
           (gr8s.kubelet::containerd-containers
             (lambda (&rest args) (declare (ignore args))
               (list (gr8s.runtime.containerd::make-cri-container-summary :id "old-container" :state gr8s.cri.v1::+containerstate-container_exited+))))
           (gr8s.kubelet::cri-container-status
             (lambda (&rest args) (declare (ignore args))
               (gr8s.runtime.containerd::make-cri-container-info :id "old-container" :state gr8s.cri.v1::+containerstate-container_exited+))))
        (gr8s.kubelet::prepare-node-pod-resources manager old)
        (gr8s.kubelet::save-pod-observation store old (gr8s.kubelet::pod-status "Succeeded"))
        (finishes (gr8s.kubelet::prepare-node-pod-resources manager new))
        (is-false (gethash (pod-uid old) (gr8s.kubelet::node-resource-manager-allocations manager)))
        (is (equalp #(1 2) (gethash "cpus" (gethash (pod-uid new) (gr8s.kubelet::node-resource-manager-allocations manager)))))))))

(test a-reboot-that-reports-slightly-less-memory-keeps-its-reservations
  ;; The kernel's MemTotal moves by a few kB between boots of the same machine.
  (with-temporary-store (store path)
    (declare (ignore store))
    (flet ((restore (&rest topology-options)
             (gr8s.kubelet::make-node-resource-manager
              path :policy "static" :topology-policy "single-numa-node" :reserved-cpus "0"
                   :topology (apply #'rm-test-topology topology-options))))
      (let ((pod (rm-test-pod "pinned" (list (rm-test-container "main" "2")))))
        (gr8s.kubelet::prepare-node-pod-resources (restore) pod)
        (let ((restored (restore :memory (- (* 1024 1024 1024) 16384))))
          (is (equal '(2 3) (coerce (gethash "cpus" (gethash (pod-uid pod) (gr8s.kubelet::node-resource-manager-allocations restored)))
                                    'list))))
        ;; What reservations do depend on still refuses to start.
        (signals error (restore :second-node-cpus #(3)))
        (signals error (restore :memory (* 16 1024 1024)))))))

;;; KEP-693: topology hints merged as upstream's policies merge them.

(defun tm-hint (mask preferred) (gr8s.kubelet::make-topology-hint mask preferred))

(defun tm-merge (policy ids &rest provider-hints)
  "(values MASK PREFERRED ADMIT) for POLICY over IDS and PROVIDER-HINTS, (resource . hints) pairs."
  (multiple-value-bind (hint admit) (gr8s.kubelet::merge-topology-hints policy ids provider-hints)
    (values (gr8s.kubelet::topology-hint-mask hint) (gr8s.kubelet::topology-hint-preferred hint) admit)))

(test topology-hints-merge-as-upstreams-policies
  (is (equal '((0) (1) (2) (0 1) (0 2) (1 2) (0 1 2)) (gr8s.kubelet::numa-masks '(2 0 1))))
  ;; The narrowest preferred mask both providers share.
  (let ((cpu (cons "cpu" (list (tm-hint '(0) t) (tm-hint '(1) t) (tm-hint '(0 1) nil))))
        (device (cons "gpu" (list (tm-hint '(1) t) (tm-hint '(0 1) nil)))))
    (dolist (policy '("best-effort" "restricted" "single-numa-node"))
      (is (equal '((1) t t) (multiple-value-list (tm-merge policy '(0 1) cpu device))))))
  ;; A request that needs both NUMA nodes: preferred at two, which single-numa-node refuses.
  (let ((cpu (cons "cpu" (list (tm-hint '(0 1) t)))))
    (is (equal '((0 1) t t) (multiple-value-list (tm-merge "best-effort" '(0 1) cpu))))
    (is (equal '((0 1) t t) (multiple-value-list (tm-merge "restricted" '(0 1) cpu))))
    (is (equal '(nil nil nil) (multiple-value-list (tm-merge "single-numa-node" '(0 1) cpu)))))
  ;; No common NUMA node: best-effort admits with every node, the others refuse.
  (let ((cpu (cons "cpu" (list (tm-hint '(0) t)))) (device (cons "gpu" (list (tm-hint '(1) t)))))
    (is (equal '((0 1) nil t) (multiple-value-list (tm-merge "best-effort" '(0 1) cpu device))))
    (is (equal '((0 1) nil nil) (multiple-value-list (tm-merge "restricted" '(0 1) cpu device)))))
  ;; No preference anywhere is preferred; single-numa-node then names no node.
  (is (equal '((0 1) t t) (multiple-value-list (tm-merge "restricted" '(0 1) (cons "gpu" :any)))))
  (is (equal '(nil t t) (multiple-value-list (tm-merge "single-numa-node" '(0 1) (cons "gpu" :any)))))
  ;; A resource that fits nowhere is no possible alignment.
  (is (equal '((0 1) nil nil) (multiple-value-list (tm-merge "restricted" '(0 1) (cons "cpu" '())))))
  ;; Preferred hints that differ make an unpreferred merge.
  (is (equal '((0) nil t) (multiple-value-list (tm-merge "best-effort" '(0 1)
                                                         (cons "cpu" (list (tm-hint '(0 1) t)))
                                                         (cons "memory" (list (tm-hint '(0) t)))))))
  ;; Of unpreferred merges, the one as wide as the widest provider's narrowest hint.
  (is (equal '((0 1) nil t)
             (multiple-value-list
              (tm-merge "best-effort" '(0 1 2 3)
                        (cons "cpu" (list (tm-hint '(0 1) t) (tm-hint '(0 1 2 3) nil)))
                        (cons "gpu" (list (tm-hint '(2 3) t) (tm-hint '(0 1 2 3) nil))))))))

(defun rm-two-socket-topology (&key (memory (* 1024 1024 1024)))
  "Two NUMA nodes of four CPUs each: node 0 has CPUs 0-3 and node 1 has 4-7."
  (gr8s.resources::core-object
   "online" #(0 1 2 3 4 5 6 7) "cpus" (gr8s.resources::core-object)
   "nodes" (vector (gr8s.resources::core-object "id" 0 "cpus" #(0 1 2 3) "memory" memory
                                                "hugepages" (gr8s.resources::core-object))
                   (gr8s.resources::core-object "id" 1 "cpus" #(4 5 6 7) "memory" memory
                                                "hugepages" (gr8s.resources::core-object)))))

(defun rm-admission-reason (manager pod)
  "The reason MANAGER refuses POD, or NIL when it admits it."
  (handler-case (progn (gr8s.kubelet::prepare-node-pod-resources manager pod) nil)
    (gr8s.runtime:resource-admission-error (condition) (gr8s.runtime:resource-admission-error-reason condition))))

(test best-effort-spans-numa-nodes-that-restricted-refuses
  (with-temporary-store (store path)
    (declare (ignore store))
    (flet ((manager (policy)
             (gr8s.kubelet::make-node-resource-manager
              (ensure-directories-exist (merge-pathnames (format nil "~A/" policy) path))
              :policy "static" :topology-policy policy :topology (rm-two-socket-topology) :reserved-cpus "0")))
      ;; Five CPUs need both NUMA nodes, while the memory would fit on one: no hint is
      ;; preferred by every manager.
      (let ((container (rm-test-container "main" "5" "32Mi")))
        (is (equal "TopologyAffinityError" (rm-admission-reason (manager "restricted") (rm-test-pod "wide" (list container)))))
        (let* ((manager (manager "best-effort")) (pod (rm-test-pod "wide" (list container))))
          (is (null (rm-admission-reason manager pod)))
          (let ((plan (gethash (pod-uid pod) (gr8s.kubelet::node-resource-manager-allocations manager)))
                (config (gr8s.kubelet::node-container-resources manager pod container)))
            (is (equalp #(0 1) (gethash "nodes" plan)))
            (is (null (gethash "node" plan)))
            (is (= 5 (length (gr8s.kubelet::parse-cpu-set (gr8s.cri.v1::cpuset-cpus config)))))
            (is (equal "0-1" (gr8s.cri.v1::cpuset-mems config)))))))))

(test restricted-pins-memory-to-a-group-of-numa-nodes-that-others-cannot-share
  (with-temporary-store (store path)
    (declare (ignore store))
    (let ((manager (gr8s.kubelet::make-node-resource-manager
                    path :policy "static" :topology-policy "restricted"
                         :topology (rm-two-socket-topology) :reserved-cpus "0")))
      ;; 1.5Gi and five CPUs both need both nodes, so that is every manager's preferred hint.
      (let* ((container (rm-test-container "main" "5" "1536Mi")) (pod (rm-test-pod "group" (list container))))
        (is (null (rm-admission-reason manager pod)))
        (let ((plan (gethash (pod-uid pod) (gr8s.kubelet::node-resource-manager-allocations manager))))
          (is (equalp #(0 1) (gethash "nodes" plan)))
          (is (= (* 1536 1024 1024) (gethash "memory" (gethash "memory" plan))))
          (is (equal "0-1" (gr8s.cri.v1::cpuset-mems (gr8s.kubelet::node-container-resources manager pod container))))))
      ;; A small Pod could have one node's memory, but both nodes are now one memory group, so
      ;; its memory can only join that group: not its preferred placement.
      (is (equal "TopologyAffinityError"
                 (rm-admission-reason manager (rm-test-pod "small" (list (rm-test-container "main" "1" "32Mi"))))))
      (is (= 1 (hash-table-count (gr8s.kubelet::node-resource-manager-allocations manager))))
      ;; The group survives a restart, and a checkpoint from before plans spanned nodes reads as one node.
      (let ((restored (gr8s.kubelet::make-node-resource-manager
                       path :policy "static" :topology-policy "restricted"
                            :topology (rm-two-socket-topology) :reserved-cpus "0")))
        (is (equal '((0 1)) (mapcar #'car (gr8s.kubelet::resource-memory-groups restored)))))
      (is (equal '(1) (gr8s.kubelet::resource-plan-nodes (gr8s.resources::core-object "node" 1))))
      (is (null (gr8s.kubelet::resource-plan-nodes (gr8s.resources::core-object "node" nil)))))))

(test memory-groups-must-not-overlap
  (let ((groups (list (cons '(0 1) nil) (cons '(2) nil))))
    (is-true (gr8s.kubelet::memory-mask-usable-p groups '(0 1)))
    (is-true (gr8s.kubelet::memory-mask-usable-p groups '(2)))
    (is-true (gr8s.kubelet::memory-mask-usable-p groups '(3)))
    (is-false (gr8s.kubelet::memory-mask-usable-p groups '(0)))
    (is-false (gr8s.kubelet::memory-mask-usable-p groups '(1 2)))
    (is-false (gr8s.kubelet::memory-mask-usable-p groups '(2 3)))
    (is-false (gr8s.kubelet::memory-mask-usable-p groups '(0 1 2)))))

;;; KEP-693 container scope, upstream's default.

(defun rm-two-socket-manager (path policy &optional (scope "container"))
  (gr8s.kubelet::make-node-resource-manager
   (ensure-directories-exist (merge-pathnames (format nil "~A-~A/" policy scope) path))
   :policy "static" :topology-policy policy :topology-scope scope
   :topology (rm-two-socket-topology) :reserved-cpus "0"))

(test container-scope-aligns-each-container-to-its-own-numa-node
  (with-temporary-store (store path)
    (declare (ignore store))
    (let ((first (rm-test-container "first" "3" "32Mi")) (second (rm-test-container "second" "3" "32Mi")))
      ;; Six CPUs fit no single NUMA node, so one hint for the whole Pod is refused...
      (is (equal "TopologyAffinityError"
                 (rm-admission-reason (rm-two-socket-manager path "single-numa-node" "pod")
                                      (rm-test-pod "split" (list first second)))))
      ;; ...while each container fits a node of its own.
      (let* ((manager (rm-two-socket-manager path "single-numa-node")) (pod (rm-test-pod "split" (list first second))))
        (is (null (rm-admission-reason manager pod)))
        (let ((one (gr8s.kubelet::node-container-resources manager pod first))
              (two (gr8s.kubelet::node-container-resources manager pod second))
              (plan (gethash (pod-uid pod) (gr8s.kubelet::node-resource-manager-allocations manager))))
          (is (equal "1-3" (gr8s.cri.v1::cpuset-cpus one)))
          (is (equal "0" (gr8s.cri.v1::cpuset-mems one)))
          (is (= 3 (length (intersection '(4 5 6 7) (gr8s.kubelet::parse-cpu-set (gr8s.cri.v1::cpuset-cpus two))))))
          (is (equal "1" (gr8s.cri.v1::cpuset-mems two)))
          (is (equal '(((0) . 33554432) ((1) . 33554432))
                     (sort (mapcar (lambda (group) (cons (car group) (gethash "memory" (cdr group))))
                                   (gr8s.kubelet::resource-plan-memory-groups plan))
                           #'< :key #'caar))))))))

(test container-scope-reuses-a-finished-init-containers-cpus
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((manager (rm-two-socket-manager path "single-numa-node"))
           (init (rm-test-container "setup" "3" "32Mi")) (main (rm-test-container "main" "3" "32Mi"))
           (pod (rm-test-pod "reuse" (list main) (list init))))
      (is (null (rm-admission-reason manager pod)))
      ;; The init container's CPUs must be in the application container's hint, so it reuses them.
      (is (equal (gr8s.cri.v1::cpuset-cpus (gr8s.kubelet::node-container-resources manager pod init))
                 (gr8s.cri.v1::cpuset-cpus (gr8s.kubelet::node-container-resources manager pod main))))
      (is (= 3 (length (gethash "cpus" (gethash (pod-uid pod) (gr8s.kubelet::node-resource-manager-allocations manager))))))
      ;; Memory the init container held is the application's again: one group's worth, not two.
      (is (equal '(((0) . 33554432))
                 (mapcar (lambda (group) (cons (car group) (gethash "memory" (cdr group))))
                         (gr8s.kubelet::resource-memory-groups manager)))))))

(test topology-manager-scope-is-checked
  (with-temporary-store (store path)
    (declare (ignore store))
    (signals error (rm-two-socket-manager path "restricted" "node"))))

;;; KEP-3545 and KEP-4622: topology manager policy options.

(test topology-policy-options-are-checked-as-upstream
  (is (equal '(:prefer-closest-numa-nodes nil :max-allowable-numa-nodes 8)
             (gr8s.kubelet::parse-topology-policy-options nil)))
  (is (equal '(:prefer-closest-numa-nodes t :max-allowable-numa-nodes 12)
             (gr8s.kubelet::parse-topology-policy-options "prefer-closest-numa-nodes=true,max-allowable-numa-nodes=12")))
  (signals error (gr8s.kubelet::parse-topology-policy-options "max-allowable-numa-nodes=4"))
  (signals error (gr8s.kubelet::parse-topology-policy-options "max-allowable-numa-nodes=many"))
  (signals error (gr8s.kubelet::parse-topology-policy-options "prefer-closest-numa-nodes=maybe"))
  (signals error (gr8s.kubelet::parse-topology-policy-options "align-by-socket=true")))

(defun rm-numa-topology (count &key distances)
  "COUNT NUMA nodes of one CPU each, CPU N on node N, with DISTANCES rows when given."
  (gr8s.resources::core-object
   "online" (coerce (loop for cpu below count collect cpu) 'vector) "cpus" (gr8s.resources::core-object)
   "nodes" (coerce (loop for id below count
                         collect (let ((node (gr8s.resources::core-object "id" id "cpus" (vector id) "memory" (* 1024 1024 1024)
                                                                          "hugepages" (gr8s.resources::core-object))))
                                   (when distances (setf (gethash "distances" node) (nth id distances)))
                                   node))
                   'vector)))

(test more-numa-nodes-than-allowed-refuse-alignment
  (with-temporary-store (store path)
    (declare (ignore store))
    (flet ((manager (policy &optional options)
             (gr8s.kubelet::make-node-resource-manager
              path :policy "none" :topology-policy policy :topology-policy-options options :topology (rm-numa-topology 9))))
      (signals error (manager "best-effort"))
      (is-true (manager "none"))
      (is-true (manager "best-effort" "max-allowable-numa-nodes=9"))
      ;; Closest NUMA nodes need their distances.
      (signals error (manager "best-effort" "max-allowable-numa-nodes=9,prefer-closest-numa-nodes=true")))))

(test prefer-closest-numa-nodes-chooses-the-nearest-pair
  ;; Nodes 0 and 1 are far apart; 0 and 2 are close. Of the two-node masks every provider
  ;; prefers, the narrowest is (0 1), the closest (0 2).
  (let ((distances (list (vector 10 30 11) (vector 30 10 30) (vector 11 30 10)))
        (hints (list (cons "cpu" (list (tm-hint '(0 1) t) (tm-hint '(0 2) t) (tm-hint '(1 2) t))))))
    (is (equal '(0 1) (gr8s.kubelet::topology-hint-mask
                       (gr8s.kubelet::merge-topology-hints "restricted" '(0 1 2) hints))))
    (is (equal '(0 2) (gr8s.kubelet::topology-hint-mask
                       (gr8s.kubelet::merge-topology-hints
                        "restricted" '(0 1 2) hints
                        :distances (loop for row in distances for id from 0 collect (cons id row))))))
    ;; End to end: two CPUs on a four-node machine, CPU 3 reserved, land on the close pair,
    ;; where without distances they would land on the lowest one.
    (with-temporary-store (store path)
      (declare (ignore store))
      (flet ((cpus (options)
               (let* ((manager (gr8s.kubelet::make-node-resource-manager
                                (ensure-directories-exist (merge-pathnames (format nil "~:[narrow~;close~]/" options) path))
                                :policy "static" :topology-policy "best-effort" :reserved-cpus "3"
                                :topology-policy-options options
                                :topology (rm-numa-topology 4 :distances (list (vector 10 30 11 30) (vector 30 10 30 30)
                                                                                (vector 11 30 10 30) (vector 30 30 30 10)))))
                      (container (rm-test-container "main" "2" "32Mi"))
                      (pod (rm-test-pod "close" (list container))))
                 (is (null (rm-admission-reason manager pod)))
                 (gr8s.cri.v1::cpuset-cpus (gr8s.kubelet::node-container-resources manager pod container)))))
        (is (equal "0-1" (cpus nil)))
        (is (equal "0,2" (cpus "prefer-closest-numa-nodes=true")))))))

;;; A synthetic two-socket machine, read from a fake sysfs as a real node's is.

(defun write-sysfs-file (root relative text)
  (let ((path (merge-pathnames relative root)))
    (ensure-directories-exist path)
    (with-open-file (out path :direction :output :if-exists :supersede) (write-string text out))))

(defun make-synthetic-sysfs (root)
  "Two NUMA nodes of four CPUs and 1Gi each, 20 apart: CPUs 0-3 on node 0, 4-7 on node 1."
  (write-sysfs-file root "cpu/online" (format nil "0-7~%"))
  (dotimes (cpu 8)
    (write-sysfs-file root (format nil "cpu/cpu~D/topology/core_id" cpu) (format nil "~D~%" cpu))
    (write-sysfs-file root (format nil "cpu/cpu~D/topology/physical_package_id" cpu) (format nil "~D~%" (floor cpu 4))))
  (dotimes (node 2)
    (write-sysfs-file root (format nil "node/node~D/cpulist" node) (format nil "~D-~D~%" (* 4 node) (+ 3 (* 4 node))))
    (write-sysfs-file root (format nil "node/node~D/meminfo" node) (format nil "Node ~D MemTotal:        1048576 kB~%" node))
    (write-sysfs-file root (format nil "node/node~D/distance" node) (if (zerop node) (format nil "10 20~%") (format nil "20 10~%")))))

(defun synthetic-machine-topology (root)
  (make-synthetic-sysfs root)
  (let ((gr8s.kubelet::*cpu-topology-directory* (merge-pathnames "cpu/" root))
        (gr8s.kubelet::*numa-topology-directory* (merge-pathnames "node/" root))
        (gr8s.kubelet::*hugepage-sysfs-directory* (merge-pathnames "no-hugepages/" root)))
    (gr8s.kubelet::discover-resource-topology)))

(test policies-place-pods-on-a-synthetic-two-socket-machine
  (with-temporary-store (store path)
    (declare (ignore store))
    (let ((topology (synthetic-machine-topology (merge-pathnames "sys/" path))) (cases 0))
      ;; Discovery reads what a real node's sysfs says.
      (is (equalp #(0 1 2 3 4 5 6 7) (gethash "online" topology)))
      (is (equal '(0 1) (gr8s.kubelet::topology-node-ids topology)))
      (is (equal '(4 5 6 7) (gr8s.kubelet::topology-node-cpus topology 1)))
      (is (= (* 1024 1024 1024) (gr8s.kubelet::topology-node-memory topology 0 "memory")))
      (is (equalp #(10 20) (gethash "distances" (aref (gethash "nodes" topology) 0))))
      (flet ((place (policy scope containers)
               "Admit a Guaranteed Pod of CONTAINERS, (name cpus) each, under POLICY and SCOPE on a fresh
node reserving CPU 0: its refusal reason, or each container's (cpuset mems)."
               (let* ((manager (gr8s.kubelet::make-node-resource-manager
                                (ensure-directories-exist (merge-pathnames (format nil "case-~D/" (incf cases)) path))
                                :policy "static" :topology-policy policy :topology-scope scope
                                :topology topology :reserved-cpus "0"))
                      (specs (loop for (name cpus) in containers collect (rm-test-container name cpus "64Mi")))
                      (pod (rm-test-pod "guaranteed" specs)))
                 (or (rm-admission-reason manager pod)
                     (loop for spec in specs
                           collect (let ((config (gr8s.kubelet::node-container-resources manager pod spec)))
                                     (list (gr8s.cri.v1::cpuset-cpus config) (gr8s.cri.v1::cpuset-mems config))))))))
        ;; Two CPUs fit node 0 beside the reserved CPU: every aligning policy pins them there.
        (dolist (policy '("best-effort" "restricted" "single-numa-node"))
          (is (equal '(("1-2" "0")) (place policy "container" '(("main" "2"))))))
        (is (equal '(("1-2" "")) (place "none" "container" '(("main" "2")))))
        ;; Five CPUs need both nodes while 64Mi fits one: only best-effort admits it.
        (is (equal "TopologyAffinityError" (place "single-numa-node" "container" '(("main" "5")))))
        (is (equal "TopologyAffinityError" (place "restricted" "container" '(("main" "5")))))
        (let ((placed (place "best-effort" "container" '(("main" "5")))))
          (is (equal "0-1" (second (first placed))))
          (is (= 5 (length (gr8s.kubelet::parse-cpu-set (first (first placed)))))))
        ;; Two containers of three CPUs: one node each at container scope, refused at Pod scope.
        (is (equal '(("1-3" "0") ("4-6" "1"))
                   (place "single-numa-node" "container" '(("first" "3") ("second" "3")))))
        (is (equal "TopologyAffinityError"
                   (place "single-numa-node" "pod" '(("first" "3") ("second" "3")))))))))

;; KEP-1769: --reserved-memory, in upstream's format, comes out of each NUMA node's memory and
;; hugepages, and --memory-manager-policy None pins no memory.
(test reserved-memory-and-the-memory-manager-policy
  (is (equal '((0 ("hugepages-2Mi" . 4194304) ("memory" . 536870912)) (1 ("memory" . 268435456)))
             (mapcar (lambda (entry) (cons (car entry) (sort (copy-list (cdr entry)) #'string< :key #'car)))
                     (gr8s.kubelet::parse-reserved-memory "0:memory=512Mi,hugepages-2Mi=4Mi;1:memory=256Mi"))))
  (is (equal '((0 ("memory" . 3072))) (gr8s.kubelet::parse-reserved-memory "0:memory=1Ki;0:memory=2Ki")) "a node given twice adds up")
  (dolist (bad '("memory=1Gi" "x:memory=1Gi" "0:cpu=1" "0:memory=lots"))
    (signals error (gr8s.kubelet::parse-reserved-memory bad)))
  (let ((topology (gr8s.kubelet::apply-reserved-memory
                   (rm-test-topology) (gr8s.kubelet::parse-reserved-memory "0:memory=512Mi;1:hugepages-2Mi=32Mi"))))
    (is (= (* 512 1024 1024) (gr8s.kubelet::topology-node-memory topology 0 "memory")))
    (is (= (* 32 1024 1024) (gr8s.kubelet::topology-node-memory topology 1 "hugepages-2Mi"))))
  (signals error (gr8s.kubelet::apply-reserved-memory (rm-test-topology) (gr8s.kubelet::parse-reserved-memory "7:memory=1Mi")))
  (signals error (gr8s.kubelet::apply-reserved-memory (rm-test-topology) (gr8s.kubelet::parse-reserved-memory "0:memory=2Gi")))
  (with-temporary-store (store path)
    (declare (ignore store))
    (signals error (test-resource-manager path :memory-policy "Dynamic"))
    ;; Static (gr8s's default): a Guaranteed Pod's memory is pinned with its CPUs.
    (let* ((manager (test-resource-manager path :topology-policy "single-numa-node" :reserved-memory "0:memory=1023Mi"))
           (container (rm-test-container "main" "1" "32Mi"))
           (pod (rm-test-pod "static" (list container))))
      (gr8s.kubelet::prepare-node-pod-resources manager pod)
      ;; Node 0 has only 1Mi left once reserved, so the Pod goes to node 1.
      (is (equal "1" (gr8s.cri.v1::cpuset-mems (gr8s.kubelet::node-container-resources manager pod container))))))
  (with-temporary-store (store path)
    (declare (ignore store))
    ;; None: CPUs still align, but memory is neither reserved nor confined.
    (let* ((manager (test-resource-manager path :topology-policy "single-numa-node" :memory-policy "None"))
           (container (rm-test-container "main" "1" "32Mi"))
           (pod (rm-test-pod "unpinned" (list container))))
      (gr8s.kubelet::prepare-node-pod-resources manager pod)
      (is (zerop (hash-table-count (gethash "memory" (gethash (pod-uid pod) (gr8s.kubelet::node-resource-manager-allocations manager))))))
      (is (equal "" (gr8s.cri.v1::cpuset-mems (gr8s.kubelet::node-container-resources manager pod container)))))))

(test memory-manager-flags-are-parsed-as-upstream
  (let ((options (gr8s.server::parse-serve-options
                  '("--memory-manager-policy" "None" "--reserved-memory" "0:memory=1Gi" "--reserved-memory" "1:memory=2Gi"))))
    (is (equal "None" (getf options :memory-manager-policy)))
    (is (equal "0:memory=1Gi;1:memory=2Gi" (getf options :reserved-memory)) "given twice, the reservations add up"))
  (signals error (gr8s.server::parse-serve-options '("--memory-manager-policy" "Dynamic")))
  (signals error (gr8s.server::parse-serve-options '("--reserved-memory" "0:cpu=1"))))

;; KEP-361: ephemeral-storage allocatable is the node filesystem less the disk eviction threshold,
;; as upstream's allocatable subtracts the hard nodefs.available threshold.
(test ephemeral-storage-allocatable-leaves-the-eviction-threshold
  (is (equal "9Gi" (gr8s.kubelet::node-ephemeral-storage-allocatable "10Gi")))
  (is (equal "0" (gr8s.kubelet::node-ephemeral-storage-allocatable "512Mi")) "never below nothing")
  (is (null (gr8s.kubelet::node-ephemeral-storage-allocatable "lots")))
  (with-temporary-store (store path)
    (declare (ignore store))
    (let* ((manager (test-resource-manager path))
           (capacity (gr8s.kubelet::node-resource-capacity-entries manager))
           (allocatable (gr8s.kubelet::node-resource-capacity-entries manager :allocatable t)))
      (when (assoc "ephemeral-storage" capacity :test #'equal)
        (is (= (- (gr8s.resources::policy-value (cdr (assoc "ephemeral-storage" capacity :test #'equal)))
                  gr8s.kubelet::+disk-eviction-threshold-bytes+)
               (gr8s.resources::policy-value (cdr (assoc "ephemeral-storage" allocatable :test #'equal)))))))))
