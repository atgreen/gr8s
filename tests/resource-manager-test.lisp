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
