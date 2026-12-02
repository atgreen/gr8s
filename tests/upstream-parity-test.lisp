;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Pin behaviour where gr8s used to differ from upstream Kubernetes without meaning
;;;; to: node lifecycle taints, DaemonSet tolerations, the scheduler's weighted scores,
;;;; ReplicaSet scale-down victims, node-pressure eviction, activeDeadlineSeconds, the
;;;; minimum stop grace, HPA scale-up without behavior, Deployment annotations, the
;;;; Forbidden message, strategic merge directives and finalizer deletion.

(in-package #:gr8s/tests)
(def-suite upstream-parity :in gr8s)
(in-suite upstream-parity)

(defun parity-node (&rest fields)
  "Return a ready agent-backed node record called node, with FIELDS as make-node-record arguments."
  ;; The caller's arguments come first: of repeated keywords the first wins.
  (apply #'gr8s.model::make-node-record (append fields (list :id "id" :name "node" :pod-cidr "10.80.0.0/20" :ready-p t))))

(defun parity-taint-keys (taints)
  "Return TAINTS as (key . effect) pairs."
  (map 'list (lambda (taint) (cons (gethash "key" taint) (gethash "effect" taint))) taints))

(defun parity-pod (&rest spec-fields)
  "Return a Pod record whose spec has SPEC-FIELDS."
  (gr8s.model::make-pod :object (gr8s.resources::core-object
                                 "spec" (apply #'gr8s.resources::core-object spec-fields))))

(test node-state-shows-as-upstream-lifecycle-taints
  (is (null (parity-taint-keys (gr8s.resources::node-lifecycle-taints (parity-node)))))
  (is (equal '(("node.kubernetes.io/unreachable" . "NoSchedule") ("node.kubernetes.io/unreachable" . "NoExecute"))
             (parity-taint-keys (gr8s.resources::node-lifecycle-taints (parity-node :ready-p nil)))))
  (is (equal '(("node.kubernetes.io/unreachable" . "NoSchedule"))
             (parity-taint-keys (gr8s.resources::node-lifecycle-taints (parity-node :ready-p nil) :no-execute nil))))
  (is (equal '(("node.kubernetes.io/not-ready" . "NoSchedule") ("node.kubernetes.io/not-ready" . "NoExecute"))
             (parity-taint-keys (gr8s.resources::node-lifecycle-taints
                                 (parity-node :runtime-down-message "container runtime is down")))))
  (is (equal '(("node.kubernetes.io/unschedulable" . "NoSchedule") ("node.kubernetes.io/memory-pressure" . "NoSchedule"))
             (parity-taint-keys (gr8s.resources::node-lifecycle-taints
                                 (parity-node :unschedulable t :memory-pressure t)))))
  (is (null (parity-taint-keys (gr8s.resources::node-lifecycle-taints (parity-node :ready-p nil :api-only t))))
      "a Node registered through the API has no agent to lose")
  ;; The Node's view shows them with its own.
  (let ((node (parity-node :unschedulable t
                           :taints (vector (gr8s.resources::core-object "key" "k" "effect" "NoSchedule")))))
    (is (equal '(("k" . "NoSchedule") ("node.kubernetes.io/unschedulable" . "NoSchedule"))
               (parity-taint-keys (gethash "taints" (gethash "spec" (gr8s.resources::node-api-object node))))))))

(test a-write-that-hands-back-lifecycle-taints-does-not-keep-them
  (let* ((node (parity-node :unschedulable t
                            :taints (vector (gr8s.resources::core-object "key" "k" "effect" "NoSchedule"))))
         (view (gr8s.resources::node-api-object node)))
    ;; kubectl uncordon patches unschedulable away, handing back the taints it read.
    (is (equal '(("k" . "NoSchedule"))
               (parity-taint-keys (gr8s.resources::node-write-taints view node))))))

(test a-cordon-can-be-tolerated-as-upstream
  (let ((plain (parity-pod))
        (tolerant (parity-pod "tolerations" (vector (gr8s.resources::core-object
                                                     "key" "node.kubernetes.io/unschedulable"
                                                     "operator" "Exists" "effect" "NoSchedule"))))
        (cordoned (parity-node :unschedulable t)))
    (is (not (gr8s.resources::pod-node-taints-allow-p plain cordoned)))
    (is (gr8s.resources::pod-node-taints-allow-p tolerant cordoned))
    (is (not (gr8s.resources::pod-node-taints-allow-p plain (parity-node :disk-pressure t)))
        "a pressured node takes no Pod that doesn't tolerate its pressure")))

(test lifecycle-no-execute-evictions-stop-when-the-cluster-is-disrupted
  (flet ((nodes (ready down)
           (append (loop repeat ready collect (parity-node))
                   (loop repeat down collect (parity-node :ready-p nil)))))
    (is (not (gr8s.resources::cluster-disrupted-p (nodes 3 0))))
    (is (not (gr8s.resources::cluster-disrupted-p (nodes 2 1))) "one node down among three is evicted from")
    (is (gr8s.resources::cluster-disrupted-p (nodes 0 1)) "a lone node's agent gone keeps its Pods")
    (is (gr8s.resources::cluster-disrupted-p (nodes 0 4)))
    (is (gr8s.resources::cluster-disrupted-p (nodes 2 3)) "more than two and 55% down")
    (is (not (gr8s.resources::cluster-disrupted-p (nodes 8 2))))))

(test lifecycle-taints-evict-pods-from-a-node-that-has-gone
  (with-temporary-store (store directory)
    (declare (ignorable directory))
    (let* ((runtime (gr8s.runtime::make-fake-runtime))
           (reconciler (gr8s.kubelet::make-reconciler store runtime))
           (gone (gr8s.controllers::register-node store (parity-node)))
           (healthy (gr8s.controllers::register-node store (parity-node :id "id2" :name "other" :pod-cidr "10.80.16.0/20")))
           (pod (create-pod store (parse-pod (gap-pod-object
                                              "nodeName" "node"
                                              "tolerations" (vector (gr8s.resources::core-object
                                                                     "key" "node.kubernetes.io/unreachable"
                                                                     "operator" "Exists" "effect" "NoExecute"
                                                                     "tolerationSeconds" 300)))))))
      ;; Registration leaves a node not ready until its agent's first heartbeat. With every node
      ;; down the cluster counts as disrupted and nothing is evicted, so one node must be up.
      (setf (gr8s.model::node-record-ready-p healthy) t
            (gr8s.model::node-record-ready-p gone) nil)
      (gr8s.resources::reconcile-node-taint-evictions reconciler 1000)
      (gr8s.resources::reconcile-node-taint-evictions reconciler 1299)
      (is (not (gr8s.kubelet::deletion-requested-p (gr8s.store::get-pod store (pod-namespace pod) (pod-name pod)))))
      (gr8s.resources::reconcile-node-taint-evictions reconciler 1300)
      ;; Evicted: deleting, or already gone, as a Pod no agent holds is.
      (is-true (handler-case (gr8s.kubelet::deletion-requested-p
                              (gr8s.store::get-pod store (pod-namespace pod) (pod-name pod)))
                 (gr8s.model:kubernetes-error (condition) (= 404 (gr8s.model:kubernetes-error-status-code condition))))))))

(test daemon-pods-get-upstreams-tolerations-and-outlast-no-schedule-taints
  (let* ((spec (gr8s.controllers::daemon-pod-spec
                (gr8s.resources::core-object
                 "hostNetwork" t
                 "tolerations" (vector (gr8s.resources::core-object "key" "node.kubernetes.io/not-ready"
                                                                    "operator" "Exists" "effect" "NoExecute"
                                                                    "tolerationSeconds" 60)))))
         (keys (parity-taint-keys (gethash "tolerations" spec))))
    (is (= 7 (length keys)))
    (is (member '("node.kubernetes.io/network-unavailable" . "NoSchedule") keys :test #'equal))
    (is (null (gethash "tolerationSeconds" (find "node.kubernetes.io/not-ready" (gethash "tolerations" spec)
                                                 :test #'equal :key (lambda (toleration) (gethash "key" toleration)))))
        "the daemon toleration replaces a limited one"))
  (let ((daemonset (gr8s.resources::core-object
                    "spec" (gr8s.resources::core-object
                            "template" (gr8s.resources::core-object
                                        "spec" (gr8s.resources::core-object "containers" #()))))))
    (flet ((decide (node) (multiple-value-list (gr8s.controllers::daemonset-node-eligible-p daemonset node))))
      (is (equal '(t t) (decide (parity-node))))
      (is (equal '(t t) (decide (parity-node :unschedulable t))) "a daemon Pod goes on a cordoned node")
      (is (equal '(nil t) (decide (parity-node :taints (vector (gr8s.resources::core-object "key" "k" "effect" "NoSchedule")))))
          "a NoSchedule taint stops new daemon Pods but keeps the running one")
      (is (equal '(nil nil) (decide (parity-node :taints (vector (gr8s.resources::core-object "key" "k" "effect" "NoExecute"))))))
      (is (equal '(nil t) (decide (parity-node :ready-p nil))) "a node that has gone keeps its daemon Pod"))))

(test prefer-no-schedule-taints-count-against-a-node
  (let ((node (parity-node :taints (vector (gr8s.resources::core-object "key" "a" "effect" "PreferNoSchedule")
                                           (gr8s.resources::core-object "key" "b" "effect" "PreferNoSchedule")
                                           (gr8s.resources::core-object "key" "c" "effect" "NoSchedule")))))
    (is (= 2 (gr8s.resources::spec-intolerable-prefer-no-schedule-count (gr8s.resources::core-object) node)))
    (is (= 1 (gr8s.resources::spec-intolerable-prefer-no-schedule-count
              (gr8s.resources::core-object "tolerations" (vector (gr8s.resources::core-object "key" "a" "operator" "Exists")))
              node)))
    (is (= 2 (gr8s.resources::spec-intolerable-prefer-no-schedule-count
              (gr8s.resources::core-object "tolerations" (vector (gr8s.resources::core-object "key" "a" "operator" "Exists"
                                                                                              "effect" "NoSchedule")))
              node))
        "only a toleration of PreferNoSchedule or of no effect counts")))

(test scheduler-scores-normalize-as-upstreams
  (is (equal '(0 50 100) (gr8s.controllers::normalize-node-scores '(0 1 2))))
  (is (equal '(100 50 0) (gr8s.controllers::normalize-node-scores '(0 1 2) :reverse t)))
  (is (equal '(100 100) (gr8s.controllers::normalize-node-scores '(0 0) :reverse t)))
  (is (equal '(0 50 100) (gr8s.controllers::normalize-affinity-scores '(-100 0 100))))
  (is (equal '(0 0) (gr8s.controllers::normalize-affinity-scores '(5 5))))
  (is (equal '(100 50 0) (gr8s.controllers::normalize-spread-scores (list 1 2 most-positive-double-float)))
      "100 * (max + min - score) / max, a node lacking a key 0")
  (is (equal '(100 100) (gr8s.controllers::normalize-spread-scores '(0 0)))))

(defun parity-replica (name &key node (phase "Running") ready since (restarts 0) (created "2026-01-01T00:00:00Z") cost)
  "Return a (pod . status) observation for scale-down ordering."
  (let ((metadata (gr8s.resources::core-object "name" name "namespace" "default" "uid" name
                                               "creationTimestamp" created)))
    (when cost
      (setf (gethash "annotations" metadata)
            (gr8s.resources::core-object "controller.kubernetes.io/pod-deletion-cost" cost)))
    (cons (gr8s.model::make-pod :name name :namespace "default" :uid name :node-name node
                                :object (gr8s.resources::core-object
                                         "metadata" metadata
                                         "spec" (gr8s.resources::core-object "nodeName" node)))
          (gr8s.resources::core-object
           "phase" phase
           "conditions" (vector (gr8s.resources::core-object "type" "Ready" "status" (if ready "True" "False")
                                                             "lastTransitionTime" (or since "2026-01-01T00:00:00Z")))
           "containerStatuses" (vector (gr8s.resources::core-object "restartCount" restarts))))))

(test replica-set-scale-down-deletes-the-pods-upstream-would
  (flet ((order (&rest pairs)
           (mapcar (lambda (pair) (pod-name (car pair))) (gr8s.controllers::replica-set-deletion-order pairs))))
    (is (equal '("unassigned" "pending" "unready" "ready")
               (order (parity-replica "ready" :node "a" :ready t)
                      (parity-replica "unready" :node "b")
                      (parity-replica "pending" :node "c" :phase "Pending")
                      (parity-replica "unassigned" :phase "Pending"))))
    (is (equal '("cheap" "dear")
               (order (parity-replica "dear" :node "a" :ready t :cost "10")
                      (parity-replica "cheap" :node "b" :ready t :cost "-5"))))
    (is (equal "doubled-2"
               (first (order (parity-replica "alone" :node "b" :ready t :created "2026-06-01T00:00:00Z")
                             (parity-replica "doubled-1" :node "a" :ready t)
                             (parity-replica "doubled-2" :node "a" :ready t :since "2026-01-02T00:00:00Z"))))
        "a Pod sharing its node goes first, the more recently ready of them")
    (is (equal '("restarted" "newer" "older")
               (order (parity-replica "older" :node "a" :ready t :created "2026-01-01T00:00:00Z")
                      (parity-replica "newer" :node "b" :ready t :created "2026-02-01T00:00:00Z")
                      (parity-replica "restarted" :node "c" :ready t :restarts 3))))))

(test node-pressure-eviction-spares-critical-pods
  (let ((critical (parity-pod "priority" 2000000000 "containers" (vector (gr8s.resources::core-object "name" "c"))))
        (ordinary (parity-pod "priority" 0 "containers" (vector (gr8s.resources::core-object "name" "c")))))
    (is (eq ordinary (gr8s.kubelet::select-memory-eviction-pod (list critical ordinary))))
    (is (null (gr8s.kubelet::select-memory-eviction-pod (list critical))))))

(test active-deadline-counts-from-start-time-and-spares-finished-pods
  (let ((pod (gr8s.model::make-pod :object (gr8s.resources::core-object
                                            "metadata" (gr8s.resources::core-object "creationTimestamp" "2026-01-01T00:00:00Z")
                                            "spec" (gr8s.resources::core-object "activeDeadlineSeconds" 60))))
        (start (gr8s.kubelet::pod-deletion-time "2026-01-01T00:10:00Z")))
    (let ((gr8s.kubelet::*pod-deletion-clock* (lambda () (+ start 30))))
      (is (gr8s.kubelet::pod-active-deadline-exceeded-p pod) "with no status, creation is the start")
      (is (not (gr8s.kubelet::pod-active-deadline-exceeded-p
                pod (gr8s.resources::core-object "phase" "Running" "startTime" "2026-01-01T00:10:00Z")))
          "the time it waited to be scheduled doesn't count"))
    (let ((gr8s.kubelet::*pod-deletion-clock* (lambda () (+ start 61))))
      (is (gr8s.kubelet::pod-active-deadline-exceeded-p
           pod (gr8s.resources::core-object "phase" "Running" "startTime" "2026-01-01T00:10:00Z")))
      (is (not (gr8s.kubelet::pod-active-deadline-exceeded-p
                pod (gr8s.resources::core-object "phase" "Succeeded" "startTime" "2026-01-01T00:10:00Z")))
          "Succeeded never turns into Failed"))))

(test a-stopping-container-gets-at-least-two-seconds
  (is (= 2 (gr8s.kubelet::container-stop-grace-seconds -5)))
  (is (= 2 (gr8s.kubelet::container-stop-grace-seconds 0)))
  (is (= 30 (gr8s.kubelet::container-stop-grace-seconds 29.2))))

(test hpa-without-behavior-scales-up-by-upstreams-older-limit
  (flet ((scale (current proposed &key (maximum 100) behavior)
           (let ((spec (gr8s.resources::core-object "minReplicas" 1 "maxReplicas" maximum)))
             (when behavior (setf (gethash "behavior" spec) (gr8s.resources::core-object)))
             (multiple-value-list
              (gr8s.controllers::hpa-normalize-replicas (gr8s.controllers::make-hpa-state) "k" spec current proposed 1000)))))
    (is (equal 4 (first (scale 1 10))) "twice the replicas or 4")
    (is (equal 6 (first (scale 3 10))))
    (is (equal "ScaleUpLimit" (second (scale 3 10))))
    (is (equal '(5 "TooManyReplicas") (subseq (scale 3 10 :maximum 5) 0 2)))
    (is (equal 3 (first (scale 2 3))))
    (is (equal 5 (first (scale 1 10 :behavior t))) "a behavior's defaulted policies: 4 Pods or 100%")))

(test deployment-annotations-reach-its-replica-set
  (let ((deployment (gr8s.resources::core-object
                     "metadata" (gr8s.resources::core-object
                                 "annotations" (gr8s.resources::core-object
                                                "kubernetes.io/change-cause" "set image"
                                                "deployment.kubernetes.io/revision" "3"
                                                "kubectl.kubernetes.io/last-applied-configuration" "{}")))))
    (is (equal '(("kubernetes.io/change-cause" . "set image"))
               (gr8s.controllers::deployment-copied-annotations deployment)))))

(test forbidden-requests-are-worded-as-upstreams
  (flet ((message (&rest arguments)
           (handler-case (progn (apply #'gr8s.apiserver::forbidden-request-error arguments) nil)
             (gr8s.model:kubernetes-error (condition)
               (list (gr8s.model:kubernetes-error-status-code condition)
                     (gr8s.model:kubernetes-error-message condition))))))
    (is (equal '(403 "pods \"web\" is forbidden: User \"u\" cannot get resource \"pods\" in API group \"\" in the namespace \"ns\"")
               (message "u" "get" "" "pods" "web" "ns" "/api/v1/namespaces/ns/pods/web")))
    (is (equal '(403 "deployments.apps is forbidden: User \"u\" cannot list resource \"deployments\" in API group \"apps\" at the cluster scope")
               (message "u" "list" "apps" "deployments" nil nil "/apis/apps/v1/deployments")))
    (is (equal '(403 "pods \"web\" is forbidden: User \"u\" cannot create resource \"pods/exec\" in API group \"\" in the namespace \"ns\"")
               (message "u" "create" "" "pods/exec" "web" "ns" "/api/v1/namespaces/ns/pods/web/exec")))
    (is (equal '(403 "forbidden: User \"u\" cannot get path \"/metrics\"")
               (message "u" "get" nil nil nil nil "/metrics")))))

(test strategic-merge-directives-upstream-sends
  (let ((schema (gr8s.resources::template-schema "io.k8s.api.apps.v1.Deployment")))
    (let ((patched (gr8s.resources::template-strategic-merge
                    (com.inuoe.jzon:parse "{\"spec\":{\"strategy\":{\"type\":\"RollingUpdate\",\"rollingUpdate\":{\"maxSurge\":1}}}}")
                    (com.inuoe.jzon:parse "{\"spec\":{\"strategy\":{\"$retainKeys\":[\"type\"],\"type\":\"Recreate\"}}}")
                    schema)))
      (is (equal "{\"type\":\"Recreate\"}"
                 (com.inuoe.jzon:stringify (gethash "strategy" (gethash "spec" patched))))))
    (let ((patched (gr8s.resources::template-strategic-merge
                    (com.inuoe.jzon:parse "{\"metadata\":{\"finalizers\":[\"a\",\"b\",\"c\"]}}")
                    (com.inuoe.jzon:parse "{\"metadata\":{\"$deleteFromPrimitiveList/finalizers\":[\"b\"]}}")
                    schema)))
      (is (equalp #("a" "c") (gethash "finalizers" (gethash "metadata" patched))))))
  (is (gr8s.apiserver::builtin-strategic-merge-schema "cronjobs") "a CronJob's lists merge by their keys")
  (is (gr8s.apiserver::builtin-strategic-merge-schema "mutatingwebhookconfigurations"))
  (is (null (gr8s.apiserver::builtin-strategic-merge-schema "customresourcedefinitions"))))

(test a-finalizer-held-deletion-bumps-the-generation-once
  (let ((metadata (gr8s.resources::core-object "generation" 4)))
    (gr8s.resources::mark-object-deleting metadata)
    (is (= 5 (gethash "generation" metadata)))
    (is (eql 0 (gethash "deletionGracePeriodSeconds" metadata)))
    (is (stringp (gethash "deletionTimestamp" metadata)))
    (gr8s.resources::mark-object-deleting metadata)
    (is (= 5 (gethash "generation" metadata)) "only the first mark bumps it")))

(test a-pod-without-spread-constraints-gets-upstreams-defaults-only-when-something-selects-it
  (with-temporary-store (store directory)
    (declare (ignorable directory))
    (let ((lonely (gr8s.model::make-pod :name "p" :namespace "default" :uid "p" :object (gr8s.resources::core-object
                                                 "metadata" (gr8s.resources::core-object "name" "p" "namespace" "default"
                                                                                         "labels" (gr8s.resources::core-object "app" "web"))
                                                 "spec" (gr8s.resources::core-object))))
          (declared (parity-pod "topologySpreadConstraints"
                                (vector (gr8s.resources::core-object "topologyKey" "kubernetes.io/hostname" "maxSkew" 1
                                                                     "whenUnsatisfiable" "ScheduleAnyway")))))
      (gr8s.store::with-store-lock (store)
        (is (equal '(nil t) (multiple-value-list (gr8s.resources::pod-scoring-spread-constraints-unlocked store lonely))))
        (multiple-value-bind (constraints system) (gr8s.resources::pod-scoring-spread-constraints-unlocked store declared)
          (is (= 1 (length constraints)))
          (is (not system)))
        (setf (gethash (gr8s.resources::core-resource-key "services" "default" "web")
                       (gr8s.store::pod-store-resources store))
              (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "web" "namespace" "default")
                                           "spec" (gr8s.resources::core-object
                                                   "selector" (gr8s.resources::core-object "app" "web"))))
        (multiple-value-bind (constraints system) (gr8s.resources::pod-scoring-spread-constraints-unlocked store lonely)
          (is-true system)
          (is (equal '("kubernetes.io/hostname" "topology.kubernetes.io/zone")
                     (mapcar (lambda (constraint) (gethash "topologyKey" constraint)) constraints)))
          (is (equal "web" (gethash "app" (gethash "matchLabels" (gethash "labelSelector" (first constraints)))))))))))

(test a-pod-failed-for-its-deadline-stays-failed
  (is-true (gr8s.kubelet::pod-failed-past-deadline-p
            (gr8s.resources::core-object "phase" "Failed" "reason" "DeadlineExceeded")))
  (is-false (gr8s.kubelet::pod-failed-past-deadline-p (gr8s.resources::core-object "phase" "Failed" "reason" "Evicted")))
  (is-false (gr8s.kubelet::pod-failed-past-deadline-p (gr8s.resources::core-object "phase" "Succeeded"))))
