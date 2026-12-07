;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Verify exact Kubernetes quantity handling, honest refusal of resources with
;;;; no enforcement, and the kubelet's CFS and memory formulas sent through CRI.

(in-package #:gr8s/tests)
(def-suite container-resources :in gr8s)
(in-suite container-resources)

(defun resource-test-pod (resources-json)
  "Return a Pod whose only container declares the RESOURCES-JSON object."
  (parse-pod (format nil "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"limited\"},\"spec\":{\"containers\":[{\"name\":\"c\",\"image\":\"busybox:latest\",\"resources\":~A}]}}" resources-json)))

(defun resource-test-container (pod)
  "Return POD's only container JSON object."
  (aref (gethash "containers" (gethash "spec" (pod-to-object pod))) 0))

(defun resource-test-cri (resources-json)
  "Return the CRI resources derived from RESOURCES-JSON."
  (gr8s.kubelet::cri-linux-container-resources (resource-test-container (resource-test-pod resources-json))))

(test oom-score-adj-follows-qos
  (let ((container (resource-test-container (resource-test-pod "{\"requests\":{\"memory\":\"100Mi\"}}"))))
    ;; Guaranteed is protected; BestEffort is sacrificed first.
    (is (= -997 (gr8s.kubelet::container-oom-score-adj "Guaranteed" container 1073741824)))
    (is (= 1000 (gr8s.kubelet::container-oom-score-adj "BestEffort" container 1073741824)))
    ;; Burstable scales inversely with the memory request against capacity, clamped.
    (let ((adj (gr8s.kubelet::container-oom-score-adj "Burstable" container 1073741824)))
      (is (<= -996 adj 999))
      (is (= adj (- 1000 (floor (* 1000 104857600) 1073741824)))))
    ;; A larger request is better protected (lower adj).
    (let ((small (resource-test-container (resource-test-pod "{\"requests\":{\"memory\":\"10Mi\"}}")))
          (big (resource-test-container (resource-test-pod "{\"requests\":{\"memory\":\"900Mi\"}}"))))
      (is (< (gr8s.kubelet::container-oom-score-adj "Burstable" big 1073741824)
             (gr8s.kubelet::container-oom-score-adj "Burstable" small 1073741824))))
    ;; With no known capacity it stays within range rather than erroring.
    (is (<= -996 (gr8s.kubelet::container-oom-score-adj "Burstable" container nil) 999))))

(test the-nodes-memory-capacity-is-read-from-meminfo
  ;; It was always NIL, so every Burstable container scored 999 whatever it requested.
  (let ((path (uiop:tmpize-pathname (merge-pathnames "meminfo" (uiop:temporary-directory)))))
    (unwind-protect
         (progn
           (with-open-file (out path :direction :output :if-exists :supersede)
             (format out "MemTotal:       32314980 kB~%MemFree:         1000000 kB~%"))
           (is (= (* 1024 32314980) (gr8s.kubelet::node-memory-capacity-bytes path))))
      (ignore-errors (delete-file path))))
  (is (integerp (gr8s.kubelet::node-memory-capacity-bytes))))

(test quantities-round-trip-exactly-without-floating-point
  (loop for (input expected) in '(("100m" 100) ("1" 1000) ("0.5" 500) ("1.5" 1500) ("2k" 2000000)
                                  ("1e3" 1000000) ("0.0001" 1) ("1001u" 2))
        do (is (= expected (gr8s.kubelet::container-milli-cpu (gr8s.kubelet::parse-container-quantity input))) input))
  (loop for (input expected) in '(("128Mi" 134217728) ("1Gi" 1073741824) ("1G" 1000000000)
                                  ("1500M" 1500000000) ("64" 64) ("1.5Ki" 1536))
        do (is (= expected (gr8s.kubelet::container-quantity-integer (gr8s.kubelet::parse-container-quantity input))) input))
  (dolist (bad '("" "1x" "abc" "1.2.3" "--1"))
    (signals kubernetes-error (gr8s.kubelet::parse-container-quantity bad)))
  ;; An enormous exponent must be refused rather than computed.
  (signals kubernetes-error (gr8s.kubelet::container-quantity-integer (gr8s.kubelet::parse-container-quantity "1e4000"))))

(test pod-pids-limit-becomes-each-containers-pids-max
  ;; Upstream's podPidsLimit is off by default; when set, a container can't fork past it.
  (let ((gr8s.kubelet::*node-swap-enabled-fn* (constantly nil)))
    (let ((cri (resource-test-cri "{}")))
      (is (null (gr8s.cri.v1::unified cri))))
    (let* ((gr8s.kubelet::*pod-pids-limit* 1024)
           (cri (resource-test-cri "{}")))
      (is (equal '(("pids.max" . "1024")) (gr8s.cri.v1::unified cri)))))
  (is (= 4096 (gr8s.server::parse-pod-pids-limit "4096")))
  (is (null (gr8s.server::parse-pod-pids-limit "-1")))
  (signals error (gr8s.server::parse-pod-pids-limit "0"))
  (signals error (gr8s.server::parse-pod-pids-limit "many")))

(test containers-use-no-swap-on-a-node-with-swap
  ;; Upstream's default swapBehavior is NoSwap: on a node with swap, containers get none.
  (let ((gr8s.kubelet::*node-swap-enabled-fn* (constantly t)))
    (is (equal "0" (cdr (assoc "memory.swap.max" (gr8s.cri.v1::unified (resource-test-cri "{}")) :test #'equal)))))
  (let ((gr8s.kubelet::*node-swap-enabled-fn* (constantly nil)))
    (is (null (assoc "memory.swap.max" (gr8s.cri.v1::unified (resource-test-cri "{}")) :test #'equal))))
  (uiop:with-temporary-file (:pathname meminfo :stream out :direction :output)
    (format out "MemTotal:       16384 kB~%SwapTotal:       2048 kB~%")
    (finish-output out)
    (is (= (* 2048 1024) (gr8s.kubelet::node-swap-bytes meminfo)))))

(test limits-become-the-kubelets-cgroup-values
  (let ((cri (resource-test-cri "{\"limits\":{\"cpu\":\"250m\",\"memory\":\"64Mi\"},\"requests\":{\"cpu\":\"100m\"}}")))
    (is (= 100000 (gr8s.cri.v1::cpu-period cri)))
    (is (= 25000 (gr8s.cri.v1::cpu-quota cri)))
    (is (= 102 (gr8s.cri.v1::cpu-shares cri)))
    (is (= 67108864 (gr8s.cri.v1::memory-limit-in-bytes cri))))
  ;; A request alone sets shares but imposes no throttling or memory limit.
  (let ((cri (resource-test-cri "{\"requests\":{\"cpu\":\"2\",\"memory\":\"64Mi\"}}")))
    (is (= 2048 (gr8s.cri.v1::cpu-shares cri)))
    (is (= 0 (gr8s.cri.v1::cpu-quota cri)))
    (is (= 0 (gr8s.cri.v1::cpu-period cri)))
    (is (= 0 (gr8s.cri.v1::memory-limit-in-bytes cri))))
  ;; Very small limits keep the kubelet's floors.
  (let ((cri (resource-test-cri "{\"limits\":{\"cpu\":\"1m\"}}")))
    (is (= 1000 (gr8s.cri.v1::cpu-quota cri)))
    (is (= 2 (gr8s.cri.v1::cpu-shares cri)))))

(test empty-resources-stay-unlimited-with-the-minimum-cpu-share
  (dolist (resources '("{}" "{\"limits\":{},\"requests\":{}}" "{\"limits\":null}"))
    (let ((cri (resource-test-cri resources)))
      (is (= 2 (gr8s.cri.v1::cpu-shares cri)) "the minimum share, as a kubelet gives")
      (is (= 0 (gr8s.cri.v1::cpu-quota cri)))
      (is (= 0 (gr8s.cri.v1::memory-limit-in-bytes cri))))))

(test pods-default-requests-from-limits-and-keep-declared-requests
  (let* ((pod (resource-test-pod "{\"limits\":{\"cpu\":\"1\",\"memory\":\"1Gi\"},\"requests\":{\"cpu\":\"500m\"}}"))
         (requests (gethash "requests" (gethash "resources" (resource-test-container pod)))))
    (is (equal "500m" (gethash "cpu" requests)))
    (is (equal "1Gi" (gethash "memory" requests)))))

(test unenforceable-or-inconsistent-resources-are-refused
  (dolist (resources '("{\"limits\":{\"hugepages-2Mi\":\"1Gi\"}}"
                       "{\"requests\":{\"nvidia.com/gpu\":\"1\"}}"
                       "{\"limits\":{\"cpu\":\"-1\"}}"
                       "{\"limits\":{\"cpu\":\"100m\"},\"requests\":{\"cpu\":\"200m\"}}"
                       "{\"claims\":[{\"name\":\"gpu\"}]}"
                       "{\"limits\":{\"cpu\":\"lots\"}}"
                       "{\"unknown\":{}}"))
    (signals kubernetes-error (resource-test-pod resources))))

(test init-containers-get-their-own-cgroup-values
  (let* ((pod (parse-pod "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"i\"},\"spec\":{\"initContainers\":[{\"name\":\"init\",\"image\":\"busybox:latest\",\"resources\":{\"limits\":{\"cpu\":\"100m\"}}}],\"containers\":[{\"name\":\"c\",\"image\":\"busybox:latest\"}]}}"))
         (init (aref (gethash "initContainers" (gethash "spec" (pod-to-object pod))) 0)))
    (is (= 10000 (gr8s.cri.v1::cpu-quota (gr8s.kubelet::cri-linux-container-resources init))))))

(test resource-totals-saturate-instead-of-expanding-a-huge-exponent
  "podster-cccw: a quantity keeps its decimal exponent, up to 2^31, and summing a Pod's
resources multiplied it out: memory: 1e2147483647 had the API server build a number of
gigabytes. No quantity means more than 2^63-1 in Kubernetes, so a total stops there."
  (let ((most #x7fffffffffffffff))
    (flet ((total (memory)
             (gethash "memory"
                      (gr8s.kubelet::pod-spec-resource-totals
                       (gr8s.resources::core-object
                        "containers" (vector (gr8s.resources::core-object
                                              "name" "c" "image" "i"
                                              "resources" (gr8s.resources::core-object
                                                           "requests" (gr8s.resources::core-object "memory" memory)))))))))
      (is (= most (total "1e30")))
      (is (= most (total "1e2147483647")))
      (is (= 1000 (total "1e3")))
      (is (= 1/1000 (total "1m"))))))

;; KEP-688: the sandbox gets the Pod's resources and overhead over CRI, as the kubelet's
;; applySandboxResources sends them for runtimes that size a sandbox.
(test sandboxes-carry-the-pods-resources-and-overhead
  (let* ((pod (parse-pod "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"sized\"},\"spec\":{\"overhead\":{\"cpu\":\"100m\",\"memory\":\"32Mi\"},\"containers\":[{\"name\":\"a\",\"image\":\"busybox\",\"resources\":{\"requests\":{\"cpu\":\"250m\"},\"limits\":{\"cpu\":\"500m\",\"memory\":\"128Mi\"}}},{\"name\":\"b\",\"image\":\"busybox\",\"resources\":{\"requests\":{\"cpu\":\"250m\",\"memory\":\"64Mi\"},\"limits\":{\"memory\":\"64Mi\"}}}]}}"))
         (spec (gethash "spec" (pod-to-object pod))))
    (multiple-value-bind (resources overhead) (gr8s.kubelet::pod-sandbox-linux-resources spec)
      ;; The Pod's own amounts, without the overhead.
      (is (= 512 (gr8s.cri.v1::cpu-shares resources)))
      (is (= 100000 (gr8s.cri.v1::cpu-period resources)))
      (is (= 50000 (gr8s.cri.v1::cpu-quota resources)))
      (is (= (* 192 1024 1024) (gr8s.cri.v1::memory-limit-in-bytes resources)))
      ;; The overhead as requests equal to limits.
      (is (= 102 (gr8s.cri.v1::cpu-shares overhead)))
      (is (= 10000 (gr8s.cri.v1::cpu-quota overhead)))
      (is (= (* 32 1024 1024) (gr8s.cri.v1::memory-limit-in-bytes overhead)))
      (let ((linux (gr8s.cri.v1::linux
                    (gr8s.runtime.containerd::make-cri-pod-sandbox-config
                     "sized" "uid" "default" 0 "/tmp/logs" nil
                     :sandbox-resources resources :sandbox-overhead overhead))))
        (is (eq resources (gr8s.cri.v1::resources linux)))
        (is (eq overhead (gr8s.cri.v1::overhead linux))))))
  ;; Without limits or overhead: the minimum share, no quota and an empty overhead.
  (multiple-value-bind (resources overhead)
      (gr8s.kubelet::pod-sandbox-linux-resources (gethash "spec" (pod-to-object (resource-test-pod "{}"))))
    (is (= 2 (gr8s.cri.v1::cpu-shares resources)))
    (is (= 0 (gr8s.cri.v1::cpu-quota resources)))
    (is (= 0 (gr8s.cri.v1::memory-limit-in-bytes resources)))
    (is (= 0 (gr8s.cri.v1::cpu-shares overhead))))
  ;; A CPU limit without a request takes its shares from the limit.
  (is (= 1024 (gr8s.cri.v1::cpu-shares (gr8s.kubelet::cri-sandbox-linux-resources nil 1 nil)))))

;; KEP-2400: LimitedSwap gives a Burstable container a share of the node's swap.
(test limited-swap-gives-burstable-containers-their-share
  (flet ((container (requests limits)
           (gr8s.resources::core-object "name" "c" "resources"
                                        (gr8s.resources::core-object "requests" requests "limits" limits)))
         (memory (amount) (gr8s.resources::core-object "memory" amount)))
    (let* ((burstable (container (memory "1Gi") (memory "2Gi")))
           (spec (gr8s.resources::core-object "containers" (vector burstable))))
      ;; NoSwap, the default, gives none.
      (is-false (gr8s.kubelet::container-limited-swap-p spec burstable))
      (let ((gr8s.kubelet::*memory-swap-behavior* "LimitedSwap"))
        (is-true (gr8s.kubelet::container-limited-swap-p spec burstable))
        ;; Not when the request is the limit, nor without memory, nor for a critical Pod.
        (let ((equal (container (memory "1Gi") (memory "1Gi"))))
          (is-false (gr8s.kubelet::container-limited-swap-p
                     (gr8s.resources::core-object "containers" (vector burstable equal)) equal)))
        (let ((none (container (gr8s.resources::core-object "cpu" "100m") (gr8s.resources::core-object))))
          (is-false (gr8s.kubelet::container-limited-swap-p
                     (gr8s.resources::core-object "containers" (vector none)) none)))
        (is-false (gr8s.kubelet::container-limited-swap-p
                   (gr8s.resources::core-object "containers" (vector burstable) "priority" 2000001000) burstable))
        ;; Nor in a Guaranteed or BestEffort Pod.
        (let ((guaranteed (container (gr8s.resources::core-object "cpu" "1" "memory" "1Gi")
                                     (gr8s.resources::core-object "cpu" "1" "memory" "1Gi"))))
          (is-false (gr8s.kubelet::container-limited-swap-p
                     (gr8s.resources::core-object "containers" (vector guaranteed)) guaranteed))))))
  ;; Its share: its request's part of the node's memory, of the node's swap.
  (is (= 512 (gr8s.kubelet::limited-swap-bytes 1024 4096 2048)))
  (is (null (gr8s.kubelet::limited-swap-bytes 8192 4096 2048)))
  (is (null (gr8s.kubelet::limited-swap-bytes 1024 0 2048))))

(test nodes-publish-the-swap-their-agents-report
  (with-temporary-store (store path)
    (declare (ignore path))
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :name "worker-a" :id "node-a" :pod-cidr "10.64.0.0/20"))
    (flet ((swap () (gethash "swap" (gethash "nodeInfo" (gethash "status" (gr8s.controllers::node-api-object
                                                                           (gr8s.controllers::get-node store "worker-a")))))))
      ;; An agent too old to report it shows none.
      (is (null (swap)))
      (gr8s.controllers::update-node-agent-info store "worker-a" "v1.37.2" "amd64" nil 2147483648)
      (is (= 2147483648 (gethash "capacity" (swap))))
      ;; No swap at all is a capacity of 0, not none.
      (gr8s.controllers::update-node-agent-info store "worker-a" "v1.37.2" "amd64" nil 0)
      (is (= 0 (gethash "capacity" (swap)))))))

;; KEP-2400: --fail-swap-on true refuses a node with swap, with upstream's message; gr8s's
;; default leaves it off, as NoSwap already keeps containers out of swap.
(test fail-swap-on-refuses-a-node-with-swap
  (let ((gr8s.kubelet::*node-swap-enabled-fn* (constantly t)))
    (handler-case (progn (gr8s.server::parse-serve-options '("--fail-swap-on" "true"))
                         (fail "a node with swap started under --fail-swap-on true"))
      (error (condition)
        (is (search "running with swap on is not supported, please disable swap or set --fail-swap-on flag to false"
                    (princ-to-string condition)))))
    (finishes (gr8s.server::parse-serve-options '("--fail-swap-on" "false")))
    (finishes (gr8s.server::parse-serve-options '())))
  (let ((gr8s.kubelet::*node-swap-enabled-fn* (constantly nil)))
    (finishes (gr8s.server::parse-serve-options '("--fail-swap-on" "true"))))
  (signals error (gr8s.server::parse-serve-options '("--fail-swap-on" "maybe"))))
