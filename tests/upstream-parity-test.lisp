;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Pin behaviour where gr8s used to differ from upstream Kubernetes without meaning
;;;; to: node lifecycle taints, DaemonSet tolerations, the scheduler's weighted scores,
;;;; ReplicaSet scale-down victims, node-pressure eviction, activeDeadlineSeconds, the
;;;; minimum stop grace, HPA scale-up without behavior, Deployment annotations, the
;;;; Forbidden message, strategic merge directives, finalizer deletion, image pull back-off
;;;; and pull policy Always, PodReadyToStartContainers, and the deadline and postStart kills.

;;;; Forbidden message, strategic merge directives and finalizer deletion; and in the API,
;;;; NotFound/AlreadyExists/Invalid wording, create on update, generated names, template probe
;;;; defaults, label and field selectors, and Pod list paging.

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
                 (gr8s.model:kubernetes-error (condition) (= 404 (gr8s.model:kubernetes-error-status-code condition)))))
      ;; As upstream's taint eviction controller (KEP-3902), the eviction is an Event.
      (let ((event (find "TaintManagerEviction" (gr8s.resources::list-core-resources store "events" (pod-namespace pod))
                         :test #'equal :key (lambda (event) (gethash "reason" event)))))
        (is (equal (format nil "Marking for deletion Pod ~A/~A" (pod-namespace pod) (pod-name pod))
                   (and event (gethash "message" event))))))))

(test a-pod-no-longer-tainted-out-has-its-deletion-cancelled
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
      (setf (gr8s.model::node-record-ready-p healthy) t
            (gr8s.model::node-record-ready-p gone) nil)
      (gr8s.resources::reconcile-node-taint-evictions reconciler 1000)
      ;; The node comes back before the toleration runs out: the pending deletion is cancelled.
      (setf (gr8s.model::node-record-ready-p gone) t)
      (gr8s.resources::reconcile-node-taint-evictions reconciler 1100)
      (is (not (gr8s.kubelet::deletion-requested-p (gr8s.store::get-pod store (pod-namespace pod) (pod-name pod)))))
      (let ((event (find "TaintManagerEviction" (gr8s.resources::list-core-resources store "events" (pod-namespace pod))
                         :test #'equal :key (lambda (event) (gethash "reason" event)))))
        (is (equal (format nil "Cancelling deletion of Pod ~A/~A" (pod-namespace pod) (pod-name pod))
                   (and event (gethash "message" event))))))))

(test disruptions-carry-the-disruption-target-condition
  ;; KEP-3329: taint eviction, Pod garbage collection and kubelet eviction record why a Pod
  ;; goes, so a Job's podFailurePolicy can ignore disruptions.
  (with-temporary-store (store directory)
    (declare (ignorable directory))
    (let* ((runtime (gr8s.runtime::make-fake-runtime))
           (reconciler (gr8s.kubelet::make-reconciler store runtime))
           (pod (create-pod store (parse-pod (gap-pod-object)))))
      (flet ((condition-of (status)
               (find "DisruptionTarget" (gethash "conditions" status #()) :key (lambda (c) (gethash "type" c)) :test #'equal)))
        (gr8s.resources::record-pod-disruption-target store pod "DeletionByPodGC" "PodGC: node no longer exists" :fail t)
        (let ((client (gr8s.store::with-store-lock (store) (gethash (pod-uid pod) (gr8s.store::pod-store-pod-client-statuses store)))))
          (is (equal "DeletionByPodGC" (gethash "reason" (condition-of client))))
          (is (equal "Failed" (gethash "phase" client))))
        (let ((status (gr8s.kubelet::evict-pod-for-storage reconciler pod "The node was low on resource: ephemeral-storage.")))
          (is (equal "TerminationByKubelet" (gethash "reason" (condition-of status)))))))))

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
           ;; Judged on 2026-02-02, as upstream's controller judges at the time it scales down.
           (mapcar (lambda (pair) (pod-name (car pair)))
                   (gr8s.controllers::replica-set-deletion-order pairs (encode-universal-time 0 0 0 2 2 2026 0)))))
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
                             (parity-replica "doubled-2" :node "a" :ready t :since "2026-02-01T00:00:00Z"))))
        "a Pod sharing its node goes first, the more recently ready of them")
    (is (equal '("restarted" "newer" "older")
               (order (parity-replica "older" :node "a" :ready t :created "2026-01-01T00:00:00Z")
                      (parity-replica "newer" :node "b" :ready t :created "2026-02-01T00:00:00Z")
                      (parity-replica "restarted" :node "c" :ready t :restarts 3))))
    ;; KEP-2185: ages in the same logarithmic bucket (32 and 31 days) tie and go by UID, so the
    ;; older Pod may go first; a Pod with no creation time counts as newest.
    (is (equal '("a-older" "z-newer")
               (order (parity-replica "z-newer" :node "a" :ready t :created "2026-01-02T00:00:00Z")
                      (parity-replica "a-older" :node "b" :ready t :created "2026-01-01T00:00:00Z"))))
    (is (equal '("unstamped" "a-older")
               (order (parity-replica "a-older" :node "a" :ready t :created "2026-01-01T00:00:00Z")
                      (parity-replica "unstamped" :node "b" :ready t :created ""))))
    (is (= 46 (gr8s.controllers::logarithmic-age-rank 0 86400)) "a day is 2^46.3 nanoseconds")
    (is (= -1 (gr8s.controllers::logarithmic-age-rank 10 10)))))

(test node-pressure-eviction-spares-critical-pods
  (let ((critical (parity-pod "priority" 2000000000 "containers" (vector (gr8s.resources::core-object "name" "c"))))
        (ordinary (parity-pod "priority" 0 "containers" (vector (gr8s.resources::core-object "name" "c")))))
    (is (eq ordinary (gr8s.kubelet::select-memory-eviction-pod (list critical ordinary))))
    (is (null (gr8s.kubelet::select-memory-eviction-pod (list critical))))))

(test disk-pressure-evicts-the-pods-the-kubelet-would
  ;; Upstream ranks Pods for nodefs pressure: over their ephemeral-storage request first, then
  ;; the lower priority, then the larger user; critical Pods never (KEP-361).
  (flet ((pod (name priority &optional request)
           (parity-pod "priority" priority
                       "containers" (vector (gr8s.resources::core-object
                                             "name" name
                                             "resources" (if request
                                                             (gr8s.resources::core-object
                                                              "requests" (gr8s.resources::core-object "ephemeral-storage" request))
                                                             (gr8s.resources::core-object)))))))
    (let* ((within (pod "within" 0 "1Gi"))
           (over (pod "over" 100 "1Ki"))
           (small (pod "small" 0))
           (large (pod "large" 0))
           (critical (pod "critical" 2000000000))
           (usage (list (cons within 1024) (cons over 4096) (cons small 10) (cons large 100000) (cons critical (expt 10 9)))))
      (flet ((usage-of (pod) (cdr (assoc pod usage))))
        ;; Every Pod but WITHIN uses more than it requested; of those the lowest priority, largest user goes.
        (is (eq large (gr8s.kubelet::select-disk-eviction-pod (list within over small large critical) #'usage-of)))
        (is (eq over (gr8s.kubelet::select-disk-eviction-pod (list within over critical) #'usage-of)))
        (is (eq within (gr8s.kubelet::select-disk-eviction-pod (list within critical) #'usage-of)))
        (is (null (gr8s.kubelet::select-disk-eviction-pod (list critical) #'usage-of)))))))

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

;;; Node runtime: image pulls, PodReadyToStartContainers, deadline and postStart kills

(test image-pull-back-off-doubles-to-five-minutes-and-resets
  (is (= 10 (gr8s.kubelet::next-image-pull-backoff nil)))
  (is (= 20 (gr8s.kubelet::next-image-pull-backoff 10)))
  (is (= 300 (gr8s.kubelet::next-image-pull-backoff 160)))
  (is (= 300 (gr8s.kubelet::next-image-pull-backoff 300)))
  (let ((failed (gr8s.kubelet::make-image-pull-job :state :failed :backoff 40 :finished-at 1000)))
    (is (= 40 (gr8s.kubelet::retried-image-pull-backoff failed 1050)))
    (is (null (gr8s.kubelet::retried-image-pull-backoff failed 1600)) "an old failure is forgotten")
    (is (null (gr8s.kubelet::retried-image-pull-backoff
               (gr8s.kubelet::make-image-pull-job :state :done :finished-at 1000) 1050))
        "a success resets the back-off")
    (is (null (gr8s.kubelet::retried-image-pull-backoff nil 1050))))
  (let* ((now 4000000000) (gr8s.kubelet::*container-lifecycle-clock* (lambda () now))
         (runtime (gr8s.runtime.containerd::make-containerd-runtime :log-root "/nonexistent/"))
         (failing t))
    (with-replaced-functions ((gr8s.runtime.containerd::cri-image-present-p (constantly nil))
                              (gr8s.kubelet::pull-image-with-credentials
                               (lambda (&rest arguments) (declare (ignore arguments))
                                 (when failing (error "manifest unknown")))))
      (flet ((attempt ()
               (handler-case (progn (gr8s.kubelet::ensure-container-image runtime "app:1" "Always"
                                                                          (constantly nil) '("uid" "main"))
                                    :ready)
                 (gr8s.runtime:container-image-pull-backoff () :backoff)
                 (gr8s.runtime:container-image-pull-error () :error)
                 (gr8s.runtime:container-image-pending () :pending)))
             (pulled () (gap-wait-for-pull runtime "app:1")))
        (is (eq :pending (attempt)))
        (pulled)
        (is (eq :error (attempt)))
        (is (eq :backoff (attempt)))
        (incf now 11)
        (is (eq :pending (attempt)) "the first back-off is 10s")
        (pulled)
        (is (eq :error (attempt)))
        (incf now 11)
        (is (eq :backoff (attempt)) "the second is 20s")
        (incf now 10)
        (is (eq :pending (attempt)))
        (setf failing nil)
        (pulled)
        (is (eq :ready (attempt)))
        (setf failing t)
        (is (eq :pending (attempt)) "under Always the next start pulls again")
        (pulled)
        (is (eq :error (attempt)))
        (incf now 11)
        (is (eq :pending (attempt)) "the success reset the back-off to 10s")))))

(test pull-policy-always-pulls-for-every-start
  (let* ((now 4000000000) (gr8s.kubelet::*container-lifecycle-clock* (lambda () now))
         (runtime (gr8s.runtime.containerd::make-containerd-runtime :log-root "/nonexistent/"))
         (pulls 0))
    (with-replaced-functions ((gr8s.runtime.containerd::cri-image-present-p (constantly t))
                              (gr8s.kubelet::pull-image-with-credentials
                               (lambda (&rest arguments) (declare (ignore arguments)) (incf pulls))))
      (flet ((attempt (container)
               (handler-case (progn (gr8s.kubelet::ensure-container-image runtime "app:latest" "Always"
                                                                          (constantly nil) (list "uid" container))
                                    :ready)
                 (gr8s.runtime:container-image-pending () :pending))))
        (is (eq :pending (attempt "main")))
        (is (eq :pending (attempt "side")) "a sibling waits for the same pull")
        (gap-wait-for-pull runtime "app:latest")
        (is (= 1 pulls))
        (is (eq :ready (attempt "main")) "the pull serves the starts that waited for it")
        (is (eq :ready (attempt "side")))
        (is (eq :pending (attempt "main")) "a later start, even at once, re-resolves the tag")
        (gap-wait-for-pull runtime "app:latest")
        (is (= 2 pulls))))))

(test pod-ready-to-start-containers-follows-the-sandbox
  (flet ((sandbox (state) (gr8s.runtime.containerd::make-cri-pod-sandbox-info :id "s" :state state))
         (status-of (condition) (gethash "status" condition)))
    (is (equal "True" (status-of (gr8s.runtime.containerd::pod-sandbox-ready-condition
                                  (sandbox gr8s.cri.v1::+podsandboxstate-sandbox_ready+) #("10.0.0.5")))))
    (is (equal "False" (status-of (gr8s.runtime.containerd::pod-sandbox-ready-condition
                                   (sandbox gr8s.cri.v1::+podsandboxstate-sandbox_ready+) #())))
        "a sandbox is not ready until it is networked")
    (is (equal "False" (status-of (gr8s.runtime.containerd::pod-sandbox-ready-condition
                                   (sandbox gr8s.cri.v1::+podsandboxstate-sandbox_notready+) #("10.0.0.5")))))
    (is (equal "False" (status-of (gr8s.runtime.containerd::pod-sandbox-ready-condition nil #("10.0.0.5"))))))
  (with-temporary-store (store path)
    (declare (ignorable path))
    (let* ((now 4000000000) (gr8s.kubelet::*pod-condition-clock* (lambda () now))
           (pod (create-pod store (grace-pod)))
           (pending (gr8s.kubelet::add-pod-status-conditions store pod (gr8s.kubelet::pod-status "Pending")))
           (condition (aref (gethash "conditions" pending) 1)))
      (is (equal "PodScheduled" (gethash "type" (aref (gethash "conditions" pending) 0))))
      (is (equal "PodReadyToStartContainers" (gethash "type" condition)) "listed right after PodScheduled")
      (is (equal "False" (gethash "status" condition)))
      (incf now 5)
      (let* ((running (gr8s.kubelet::add-pod-status-conditions
                       store pod (gr8s.resources::core-object
                                  "phase" "Pending" "podIP" "10.0.0.5"
                                  "conditions" (vector (gr8s.resources::core-object
                                                        "type" "PodReadyToStartContainers" "status" "True")))))
             (ready (condition-status-for-test running "PodReadyToStartContainers")))
        (is (equal "True" (gethash "status" ready)))
        (is (not (equal (gethash "lastTransitionTime" condition) (gethash "lastTransitionTime" ready)))))))
  (is (equal "True" (gr8s.kubelet::pod-ready-to-start-containers-status
                     (gr8s.resources::core-object "phase" "Running" "podIP" "10.0.0.5")))
      "a report without the condition counts an unfinished Pod with an IP as networked")
  (is (equal "False" (gr8s.kubelet::pod-ready-to-start-containers-status
                      (gr8s.resources::core-object "phase" "Running" "podIP" "10.0.0.5"
                                                   "conditions" (vector (gr8s.resources::core-object
                                                                         "type" "PodReadyToStartContainers"
                                                                         "status" "False"))))))
  ;; A finished Pod's sandbox is stopped, so it reports False even if its last report said True.
  (dolist (phase '("Succeeded" "Failed"))
    (is (equal "False" (gr8s.kubelet::pod-ready-to-start-containers-status
                        (gr8s.resources::core-object "phase" phase "podIP" "10.0.0.5"
                                                     "conditions" (vector (gr8s.resources::core-object
                                                                           "type" "PodReadyToStartContainers"
                                                                           "status" "True"))))))))

(test a-pod-past-its-deadline-is-killed-with-its-grace-period
  (let ((deadlines nil) (gr8s.kubelet::*pod-deletion-clock* (lambda () 1000)))
    (with-replaced-functions ((gr8s.kubelet::stop-pod-past-deadline
                               (lambda (runtime pod deadline) (declare (ignore runtime pod)) (push deadline deadlines))))
      (let ((status (gr8s.kubelet::fail-pod-past-deadline nil (grace-pod 45))))
        (is (equal "DeadlineExceeded" (gethash "reason" status)))
        (is (gr8s.kubelet::pod-failed-past-deadline-p status)))
      (gr8s.kubelet::fail-pod-past-deadline nil (parse-pod *valid-pod-json*))
      (is (equal '(1030 1045) deadlines) "the Pod's terminationGracePeriodSeconds, 30 by default")))
  (is (not (gr8s.kubelet::pod-failed-past-deadline-p (gr8s.kubelet::pod-status "Failed" :reason "Evicted"))))
  (let ((runtime (gr8s.runtime.containerd::make-containerd-runtime :log-root "/nonexistent/")))
    (with-replaced-functions ((gr8s.kubelet::containerd-owned-sandbox (constantly nil))
                              (gr8s.kubelet::poll-runtime-pod-deletion
                               (lambda (&rest arguments) (declare (ignore arguments)) (error "nothing left to stop"))))
      (finishes (gr8s.kubelet::stop-pod-past-deadline runtime (grace-pod) 2000)))))

(test a-failed-post-start-hook-kills-its-container-through-pre-stop
  (let* ((pod (parse-pod "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"p\",\"uid\":\"u1\"},\"spec\":{\"terminationGracePeriodSeconds\":45,\"containers\":[{\"name\":\"c\",\"image\":\"a:1\",\"lifecycle\":{\"postStart\":{\"exec\":{\"command\":[\"false\"]}},\"preStop\":{\"exec\":{\"command\":[\"true\"]}}}}]}}"))
         (runtime (gr8s.runtime.containerd::make-containerd-runtime :log-root "/nonexistent/"))
         (stops nil))
    (with-replaced-functions ((gr8s.kubelet::containerd-sandbox-address (constantly "10.0.0.5"))
                              (gr8s.kubelet::run-container-hook (lambda (&rest arguments) (declare (ignore arguments))
                                                                  (values nil "exit 1")))
                              (gr8s.kubelet::record-container-lifecycle-event (constantly nil))
                              (gr8s.kubelet::cri-container-status
                               (lambda (socket id &rest options) (declare (ignore socket options))
                                 (gr8s.runtime.containerd::make-cri-container-info :id id :name "c")))
                              (gr8s.kubelet::stop-container-with-pre-stop
                               (lambda (runtime pod info deadline address)
                                 (declare (ignore runtime pod))
                                 (push (list (gr8s.runtime.containerd::cri-container-info-id info)
                                             (- deadline (get-universal-time)) address)
                                       stops))))
      (gr8s.kubelet::start-container-post-start-hook runtime pod (aref (pod-containers pod) 0) "cid" "sid")
      (loop repeat 200 while (gr8s.kubelet::container-post-start-pending-p runtime "cid") do (sleep 0.01))
      (is (= 1 (length stops)))
      (when stops
        (destructuring-bind (id grace address) (first stops)
          (is (equal "cid" id))
          (is (<= 43 grace 45) "the Pod's grace period")
          (is (equal "10.0.0.5" address)))))))

(test a-rolling-update-never-scales-its-new-replicaset-down-to-make-room
  ;; NewRSNewReplicas: at or over desired + maxSurge the new set keeps its replicas.
  (is (= 3 (gr8s.controllers::deployment-new-set-replicas 3 6 4 1)) "the old sets shrink first")
  (is (= 1 (gr8s.controllers::deployment-new-set-replicas 0 4 4 1)))
  (is (= 4 (gr8s.controllers::deployment-new-set-replicas 1 3 4 2)) "grows by the room, at most to desired")
  (is (= 4 (gr8s.controllers::deployment-new-set-replicas 6 6 4 1)) "above desired it is scaled to desired"))

(test deployment-progress-is-tested-as-upstream-tests-it
  (flet ((status (replicas updated ready available)
           (gr8s.resources::core-object "replicas" replicas "updatedReplicas" updated
                                        "readyReplicas" ready "availableReplicas" available)))
    (let ((prior (status 4 2 3 3)))
      (is (not (gr8s.controllers::deployment-progress-p prior (status 4 2 3 3))) "a generation alone is no progress")
      (is (gr8s.controllers::deployment-progress-p prior (status 4 3 3 3)) "more updated")
      (is (gr8s.controllers::deployment-progress-p prior (status 3 2 3 3)) "fewer old")
      (is (gr8s.controllers::deployment-progress-p prior (status 4 2 4 3)) "more ready")
      (is (gr8s.controllers::deployment-progress-p prior (status 4 2 3 4)) "more available")
      (is (not (gr8s.controllers::deployment-progress-p prior (status 5 2 2 2))) "more old, fewer ready"))))

(test deployment-progressing-reasons-are-upstreams
  (let* ((now 3900000000)
         (gr8s.controllers::*workload-clock* (lambda () now))
         (zero (gr8s.resources::core-object "replicas" 0 "updatedReplicas" 0)))
    (flet ((progressing (previous &rest keys)
             ;; The caller's keys come first: of repeated keywords the first wins.
             (apply #'gr8s.controllers::deployment-progressing-condition
                    (coerce previous 'vector) zero zero (append keys (list :name "web" :deadline 600 :now now))))
           (old (reason status &optional (time now))
             (gr8s.resources::core-object "type" "Progressing" "status" status "reason" reason "message" "m"
                                          "lastUpdateTime" (gr8s.store::current-timestamp time)
                                          "lastTransitionTime" (gr8s.store::current-timestamp time))))
      (let ((created (progressing nil :created t :set-name "web-abc")))
        (is (equal "NewReplicaSetCreated" (gethash "reason" created)))
        (is (equal "Created new replica set \"web-abc\"" (gethash "message" created))))
      (let ((found (progressing nil :set-name "web-abc")))
        (is (equal "FoundNewReplicaSet" (gethash "reason" found)))
        (is (equal "Found new replica set \"web-abc\"" (gethash "message" found))))
      (is (equal "ReplicaSetUpdated" (gethash "reason" (progressing (list (old "ReplicaSetUpdated" "True")) :set-name "web-abc")))
          "without progress the condition is kept")
      (let ((paused (progressing (list (old "ReplicaSetUpdated" "True")) :paused t :set-name "web-abc")))
        (is (equal '("Unknown" "DeploymentPaused") (list (gethash "status" paused) (gethash "reason" paused)))))
      (let ((resumed (progressing (list (old "DeploymentPaused" "Unknown")) :set-name "web-abc")))
        (is (equal '("Unknown" "DeploymentResumed" "Deployment is resumed")
                   (list (gethash "status" resumed) (gethash "reason" resumed) (gethash "message" resumed)))))
      (let ((late (progressing (list (old "ReplicaSetUpdated" "True" (- now 601))) :set-name "web-abc")))
        (is (equal '("False" "ProgressDeadlineExceeded") (list (gethash "status" late) (gethash "reason" late)))))
      (is (equal "ProgressDeadlineExceeded"
                 (gethash "reason" (progressing (list (old "ProgressDeadlineExceeded" "False")) :paused t)))
          "a timed-out rollout is not marked paused")
      (is (null (progressing nil :set-name "web-abc" :deadline 2147483647)) "no deadline, no condition"))))

(test statefulset-scale-down-hands-claims-to-condemned-pods-only
  (flet ((stateful-set (when-deleted)
           (gr8s.resources::core-object
            "apiVersion" "apps/v1" "kind" "StatefulSet"
            "metadata" (gr8s.resources::core-object "name" "web" "uid" "set-uid")
            "spec" (gr8s.resources::core-object
                    "volumeClaimTemplates" (vector (gr8s.resources::core-object
                                                    "metadata" (gr8s.resources::core-object "name" "data")))
                    "persistentVolumeClaimRetentionPolicy"
                    (gr8s.resources::core-object "whenScaled" "Delete" "whenDeleted" when-deleted))))
         (owners (references)
           (map 'list (lambda (reference) (list (gethash "kind" reference) (gethash "name" reference))) references)))
    (is (= 3 (gr8s.controllers::statefulset-claim-ordinal (stateful-set "Retain") "data-web-3")))
    (is (null (gr8s.controllers::statefulset-claim-ordinal (stateful-set "Retain") "other-web-3")))
    (let* ((retain (stateful-set "Retain"))
           (handed (gr8s.controllers::statefulset-scaled-claim-references #() retain "web-2" "pod-uid" t)))
      (is (equal '(("Pod" "web-2")) (owners handed)))
      (is (null (gr8s.controllers::statefulset-scaled-claim-references handed retain "web-2" "pod-uid" t)) "already handed")
      (is (equalp #() (gr8s.controllers::statefulset-scaled-claim-references handed retain "web-2" "pod-uid" nil))
          "a Pod back in range gives its claim up"))
    (let* ((delete (stateful-set "Delete"))
           (owned (vector (gr8s.resources::core-object "apiVersion" "apps/v1" "kind" "StatefulSet" "name" "web" "uid" "set-uid"))))
      (is (equal '(("Pod" "web-2")) (owners (gr8s.controllers::statefulset-scaled-claim-references owned delete "web-2" "pod-uid" t)))
          "the set lets go of a condemned Pod's claim")
      (is (null (gr8s.controllers::statefulset-scaled-claim-references owned delete "web-1" "pod-uid" nil))))))

(test cronjob-missed-start-times-are-counted-as-upstream-counts-them
  (let ((schedule (gr8s.controllers::parse-cron "* * * * *")) (earliest 3900000000))
    (is (= 0 (gr8s.controllers::cronjob-missed-count schedule earliest (+ earliest 30) nil)))
    (is (= 1 (gr8s.controllers::cronjob-missed-count schedule earliest (+ earliest 90) nil)))
    (is (= 150 (gr8s.controllers::cronjob-missed-count schedule earliest (+ earliest (* 150 60)) nil)))))

(test unschedulable-messages-carry-upstreams-preemption-part-and-filter-order
  (with-temporary-store (store directory)
    (declare (ignorable directory))
    (register-capacity-node store "worker-a" "node-a" "10.64.0.0/20" "2" "1Gi")
    (let ((first (create-pod store (capacity-test-pod "first" :cpu "1500m")))
          (second (create-pod store (capacity-test-pod "second" :cpu "1"))))
      (is (gr8s.controllers::schedule-pod store first))
      (is-false (gr8s.controllers::schedule-pod store second))
      (flet ((message () (gr8s.store::with-store-lock (store) (gr8s.resources::pod-unschedulable-message store second))))
        (is (equal "0/1 nodes are available: 1 Insufficient cpu. preemption: 0/1 nodes are available: 1 No preemption victims found for incoming pod.."
                   (message)))
        ;; NodeUnschedulable runs before NodeResourcesFit, so a cordon is the reason given.
        (setf (gr8s.model::node-record-unschedulable
               (gr8s.store::with-store-lock (store) (gethash "worker-a" (gr8s.store::pod-store-nodes store))))
              t)
        (is (equal "0/1 nodes are available: 1 node(s) were unschedulable. preemption: 0/1 nodes are available: 1 Preemption is not helpful for scheduling.."
                   (message)))
        ;; A Pod that may not preempt is told so instead.
        (setf (gethash "preemptionPolicy" (gethash "spec" (gr8s.model::pod-to-object second))) "Never")
        (is (equal "0/1 nodes are available: 1 node(s) were unschedulable. preemption: not eligible due to preemptionPolicy=Never."
                   (message)))))))

(defun parity-labelled-pod (name &key (labels (gr8s.resources::core-object "app" "web")) (priority 0) (namespace "default"))
  "Return a Pod record called NAME with LABELS and PRIORITY."
  (gr8s.model::make-pod :name name :namespace namespace :uid name
                        :object (gr8s.resources::core-object
                                 "metadata" (gr8s.resources::core-object "name" name "namespace" namespace "labels" labels)
                                 "spec" (gr8s.resources::core-object "priority" priority))))

(test preemption-counts-disruption-budget-violations-as-upstream
  (flet ((budget (allowed &key (selector (gr8s.resources::core-object "matchLabels" (gr8s.resources::core-object "app" "web")))
                                (namespace "default") disrupted)
           (gr8s.resources::core-object
            "metadata" (gr8s.resources::core-object "name" "b" "namespace" namespace)
            "spec" (gr8s.resources::core-object "selector" selector)
            "status" (gr8s.resources::core-object "disruptionsAllowed" allowed
                                                  "disruptedPods" (or disrupted (gr8s.resources::core-object)))))
         (names (pods) (mapcar #'pod-name pods)))
    (let ((pods (list (parity-labelled-pod "a") (parity-labelled-pod "b") (parity-labelled-pod "c")
                      (parity-labelled-pod "d" :labels (gr8s.resources::core-object)))))
      (is (equal '("b" "c") (names (gr8s.resources::pdb-violating-pods pods (list (budget 1))))))
      (is (equal '("c") (names (gr8s.resources::pdb-violating-pods
                                 pods (list (budget 1 :disrupted (gr8s.resources::core-object "a" "2026-12-02T00:00:00Z"))))))
          "a Pod the budget already counts as disrupted spends nothing")
      (is (null (gr8s.resources::pdb-violating-pods pods (list (budget 0 :selector (gr8s.resources::core-object)))))
          "an empty selector matches nothing")
      (is (null (gr8s.resources::pdb-violating-pods pods (list (budget 0 :namespace "other"))))))
    ;; The fewest violations wins before the victims' priorities are compared.
    (let ((cheap (list* 1 (parity-node :name "a") (list (parity-labelled-pod "low" :priority 0))))
          (dear (list* 0 (parity-node :name "b") (list (parity-labelled-pod "high" :priority 100)))))
      (is (gr8s.resources::preemption-plan-better-p dear cheap))
      (is (not (gr8s.resources::preemption-plan-better-p cheap dear))))))

(defun parity-error (function)
  "Return the kubernetes-error FUNCTION signals, or NIL."
  (handler-case (progn (funcall function) nil)
    (gr8s.model:kubernetes-error (condition) condition)))

(test not-found-and-already-exists-are-worded-as-upstream
  (let ((missing (parity-error (lambda () (gr8s.resources::core-resource-not-found "configmaps" "x")))))
    (is (= 404 (gr8s.model:kubernetes-error-status-code missing)))
    (is (equal "configmaps \"x\" not found" (gr8s.model:kubernetes-error-message missing)))
    (let ((details (gr8s.model:kubernetes-error-details missing)))
      (is (equal "x" (gethash "name" details)))
      (is (equal "configmaps" (gethash "kind" details)))
      (is (null (nth-value 1 (gethash "group" details))) "the core group is omitted")))
  (let ((taken (parity-error (lambda () (gr8s.resources::core-resource-already-exists "deployments" "web")))))
    (is (= 409 (gr8s.model:kubernetes-error-status-code taken)))
    (is (equal "deployments.apps \"web\" already exists" (gr8s.model:kubernetes-error-message taken)))
    (is (equal "apps" (gethash "group" (gr8s.model:kubernetes-error-details taken)))))
  (is (equal '("widgets" "example.com")
             (multiple-value-list (gr8s.resources::core-resource-group-resource "custom:example.com/widgets"))))
  (with-temporary-store (store directory)
    (declare (ignorable directory))
    (is (equal "configmaps \"absent\" not found"
               (gr8s.model:kubernetes-error-message
                (parity-error (lambda () (gr8s.resources::get-core-resource store "configmaps" "default" "absent"))))))))

(test an-invalid-error-names-the-object-and-carries-a-cause
  (let* ((bare (make-condition 'gr8s.model:kubernetes-error :status-code 422 :reason "Invalid"
                                                           :message "spec.replicas must be a nonnegative int32"))
         (worded (gr8s.apiserver::invalid-error-with-details bare "Deployment" "apps" "bad"))
         (details (gr8s.model:kubernetes-error-details worded))
         (cause (aref (gethash "causes" details) 0)))
    (is (equal "Deployment.apps \"bad\" is invalid: spec.replicas must be a nonnegative int32"
               (gr8s.model:kubernetes-error-message worded)))
    (is (equal '("bad" "apps" "Deployment")
               (list (gethash "name" details) (gethash "group" details) (gethash "kind" details))))
    (is (equal "FieldValueInvalid" (gethash "reason" cause)))
    (is (equal "spec.replicas" (gethash "field" cause)))
    (is (equal "spec.replicas must be a nonnegative int32" (gethash "message" cause))))
  (is (null (gr8s.apiserver::invalid-message-field "data and binaryData overlap")))
  (is (equal "metadata.generateName" (gr8s.apiserver::invalid-message-field "metadata.generateName is invalid")))
  ;; A validator's bare 422 gets the details at the request boundary; a webhook's denial does not.
  (flet ((through (message)
           (parity-error (lambda ()
                           (gr8s.apiserver::call-with-invalid-details
                            "configmaps" (lambda () "cm")
                            (lambda () (gr8s.resources::core-resource-error 422 "Invalid" message)))))))
    (is (equal "ConfigMap \"cm\" is invalid: data is too big" (gr8s.model:kubernetes-error-message (through "data is too big"))))
    (is (null (gr8s.model:kubernetes-error-details (through "admission webhook \"w\" denied the request: no"))))))

(test generated-names-cut-the-prefix-and-use-upstreams-alphabet
  (with-temporary-store (store directory)
    (declare (ignorable directory))
    (let* ((prefix (make-string 70 :initial-element #\a))
           (created (gr8s.resources::create-core-resource
                     store "configmaps"
                     (gr8s.resources::core-object "apiVersion" "v1" "kind" "ConfigMap"
                                                  "metadata" (gr8s.resources::core-object "generateName" prefix))
                     "default"))
           (name (gethash "name" (gethash "metadata" created))))
      (is (= 63 (length name)))
      (is (equal (subseq prefix 0 58) (subseq name 0 58)))
      (is (every (lambda (character) (find character "bcdfghjklmnpqrstvwxz2456789")) (subseq name 58))))))

(test a-put-to-a-missing-object-creates-only-where-upstream-allows-it
  (with-temporary-store (store directory)
    (declare (ignorable directory))
    (dolist (resource '("roles" "rolebindings" "clusterroles" "clusterrolebindings" "serviceaccounts"
                        "endpoints" "endpointslices" "limitranges" "leases" "events"))
      (is-true (gr8s.apiserver::core-resource-put-creates-p store resource "default" "absent") "~A" resource))
    (dolist (resource '("configmaps" "secrets" "deployments" "namespaces"))
      (is (null (gr8s.apiserver::core-resource-put-creates-p store resource "default" "absent")) "~A" resource))
    (setf (gethash (gr8s.resources::core-resource-key "roles" "default" "present") (gr8s.store::pod-store-resources store))
          (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "present" "namespace" "default")))
    (is (null (gr8s.apiserver::core-resource-put-creates-p store "roles" "default" "present")))))

(test pod-templates-get-the-probe-defaults-pods-get
  (let* ((probe (lambda () (gr8s.resources::core-object "httpGet" (gr8s.resources::core-object "port" 80))))
         (spec (gr8s.resources::core-object
                "containers" (vector (gr8s.resources::core-object "name" "c" "image" "i:1"
                                                                  "livenessProbe" (funcall probe)
                                                                  "readinessProbe" (gr8s.resources::core-object
                                                                                    "tcpSocket" (gr8s.resources::core-object "port" 80)
                                                                                    "periodSeconds" 5)))
                "initContainers" (vector (gr8s.resources::core-object "name" "i" "image" "i:1" "startupProbe" (funcall probe)))))
         (template (gr8s.resources::core-object "metadata" (gr8s.resources::core-object) "spec" spec))
         (defaulted (gr8s.resources::defaulted-pod-template template)))
    (gr8s.resources::default-pod-template-spec-object spec)
    (let* ((container (aref (gethash "containers" spec) 0))
           (liveness (gethash "livenessProbe" container)))
      (is (equal '(1 10 1 3) (mapcar (lambda (field) (gethash field liveness))
                                     '("timeoutSeconds" "periodSeconds" "successThreshold" "failureThreshold"))))
      (is (equal "HTTP" (gethash "scheme" (gethash "httpGet" liveness))))
      (is (= 5 (gethash "periodSeconds" (gethash "readinessProbe" container))) "a set value stays")
      (is (= 3 (gethash "failureThreshold" (gethash "startupProbe" (aref (gethash "initContainers" spec) 0))))))
    ;; A template stored before these defaults compares equal to one stored since.
    (is (equalp defaulted (gr8s.resources::defaulted-pod-template template)))))

(test label-selectors-parse-as-upstreams-do
  (flet ((matches (selector labels)
           (funcall (gr8s.apiserver::core-selector-predicate selector)
                    (gr8s.resources::core-object "metadata" (gr8s.resources::core-object
                                                             "labels" (apply #'gr8s.resources::core-object labels))))))
    (is-true (matches "env in(a,b)" '("env" "a")))
    (is-true (matches "env notin (a, b)" '("env" "c")))
    (is (not (matches "env notin(a,b)" '("env" "b"))))
    (is-true (matches "tier,env in (a),!gone" '("env" "a" "tier" "x")))
    (is-true (matches "n>5" '("n" "6")))
    (is (not (matches "n > 5" '("n" "5"))))
    (is-true (matches "n<5" '("n" "-1")))
    (is (not (matches "n<5" '("n" "x"))) "a label that isn't an integer never matches")
    (is (not (matches "n<5" '())))
    (is-true (matches "a = b" '("a" "b")))
    (is-true (matches "a==" '("a" ""))))
  (is (= 400 (gr8s.model:kubernetes-error-status-code
              (parity-error (lambda () (gr8s.apiserver::core-selector-predicate "n>five"))))))
  (is (= 400 (gr8s.model:kubernetes-error-status-code
              (parity-error (lambda () (gr8s.apiserver::core-selector-predicate "env in a")))))))

(test field-selectors-read-upstreams-selectable-fields
  (flet ((matches (selector object &optional paths)
           (funcall (gr8s.apiserver::core-selector-predicate
                     selector :fields t :field-paths (or paths (gr8s.apiserver::pod-selector-field-paths)))
                    object)))
    (let ((pod (gr8s.resources::core-object "kind" "Pod" "metadata" (gr8s.resources::core-object "name" "p")
                                            "spec" (gr8s.resources::core-object "schedulerName" "custom")
                                            "status" (gr8s.resources::core-object "nominatedNodeName" "n1"))))
      (is-true (matches "spec.hostNetwork=false" pod))
      (is-true (matches "spec.schedulerName=custom,status.nominatedNodeName=n1" pod)))
    (let ((job (gr8s.resources::core-object "kind" "Job" "metadata" (gr8s.resources::core-object "name" "j")
                                            "status" (gr8s.resources::core-object "succeeded" 2))))
      (is-true (matches "status.successful=2" job (gr8s.resources::core-resource-field-paths "jobs")))
      (is-true (matches "status.successful=0" (gr8s.resources::core-object "kind" "Job" "metadata" (gr8s.resources::core-object))
                        (gr8s.resources::core-resource-field-paths "jobs"))))
    (is-true (matches "status.phase=Active"
                      (gr8s.resources::core-object "kind" "Namespace" "metadata" (gr8s.resources::core-object)
                                                   "status" (gr8s.resources::core-object "phase" "Active"))
                      (gr8s.resources::core-resource-field-paths "namespaces")))))

(test a-pod-list-continues-from-its-token
  (with-temporary-store (store directory)
    (declare (ignorable directory))
    ;; The first core write chooses the key tokens are signed with.
    (gr8s.resources::create-core-resource
     store "configmaps" (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "key")) "default")
    (is (equal (list (gr8s.store::with-store-lock (store) (gr8s.store::pod-store-pod-revision store)) nil)
               (multiple-value-list (gr8s.apiserver::pod-list-continuation store nil "" "" nil))))
    (let ((token (gr8s.resources::encode-template-token store nil "app=web" "" 0 "default/a" "pods")))
      (multiple-value-bind (revision last-key expired) (gr8s.apiserver::pod-list-continuation store nil "app=web" "" token)
        (is (= 0 revision))
        (is (equal "default/a" last-key))
        (is (null expired)))
      (is (= 400 (gr8s.model:kubernetes-error-status-code
                  (parity-error (lambda () (gr8s.apiserver::pod-list-continuation store nil "app=db" "" token)))))
          "a token is bound to its selectors"))))

(test service-addresses-and-node-ports-come-from-above-the-static-band
  (is (= 256 (gr8s.controllers::service-range-static-band (expt 2 20) 16 16 256)) "a /12 leaves its first 256 addresses")
  (is (= 16 (gr8s.controllers::service-range-static-band 256 16 16 256)) "a /24 at least 16")
  (is (= 0 (gr8s.controllers::service-range-static-band 16 16 16 256)) "a range too small has none")
  (is (= 86 (gr8s.controllers::service-range-static-band 2768 32 16 128)) "30000-32767 leaves 30000-30085 to users"))
