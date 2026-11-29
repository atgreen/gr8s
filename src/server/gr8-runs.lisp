;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Give each gr8 run a namespace of its own (podster-1prn). The agent in a sandbox
;;;; may want Pods of its own: a database for its tests, a service to try. For a run
;;;; Pod gr8 labels gr8s.io/gr8-cluster, this pass makes namespace run-POD, owned by
;;;; the run's user as their gr8-USER namespace is, with Pod Security restricted, a
;;;; quota of the run's own CPU and memory, an "agent" ServiceAccount that may manage
;;;; what's in it and nothing else, and network policy holding its Pods to what the run
;;;; may reach. The sandbox never holds the account's token: the egress proxy injects
;;;; it into the run's requests to +gr8-run-api-host+. When the run's Pod is gone, the
;;;; namespace goes, and with it the account and every token it had.

(in-package #:gr8s.server)

(defparameter +gr8-cluster-label+ "gr8s.io/gr8-cluster"
  "The label gr8 gives a run Pod that gets a namespace of its own.")

(defparameter +gr8-run-label+ "gr8s.io/gr8-run"
  "The label naming a gr8 run, its Pod's name.")

(defparameter +gr8-run-uid-annotation+ "gr8s.io/gr8-run-uid"
  "A run namespace's record of its run Pod's UID: a later Pod of the same name is
another run.")

(defparameter +gr8-run-source-annotation+ "gr8s.io/gr8-run-namespace"
  "A run namespace's record of the namespace its run Pod is in.")

(defparameter +gr8-run-token-seconds+ (* 7 24 60 60)
  "How long a run's token lives; the pass renews it a day before it ends.")

(defparameter +gr8-run-account+ "agent")

(defparameter +gr8-run-pod-limit+ "32"
  "How many Pods a run's namespace may hold at once.")

(defun gr8-run-namespace-name (run)
  "The namespace of the run in the Pod named RUN."
  (let ((name (concatenate 'string "run-" run)))
    (string-right-trim "-" (subseq name 0 (min 63 (length name))))))

(defun gr8-run-pod-p (pod)
  "Whether POD asks for a namespace of its own: a gr8 sandbox, labelled for one. Its
namespace must not itself be a run's (see GR8-RUN-SOURCE-NAMESPACE-P)."
  (let ((labels (gethash "labels" (gethash "metadata" (gr8s.model:pod-to-object pod)) (core-object))))
    (and (gethash gr8s.network::+gr8-sandbox-label+ labels)
         (equal "true" (gethash +gr8-cluster-label+ labels))
         (equal (gr8s.model:pod-name pod) (gethash +gr8-run-label+ labels)))))

(defun gr8-run-source-namespace-p (namespace)
  "Whether NAMESPACE (an object) may hold a run Pod that gets a namespace of its own:
any but a run's. A Pod the agent makes in its run's namespace, labelled as a run, would
otherwise get a run namespace of its own, and its agent's token in a Secret the first
agent may read (podster-g4nm.26), and so on without end."
  (null (gethash +gr8-run-uid-annotation+ (gethash "annotations" (gethash "metadata" namespace) (core-object)))))

(defun gr8-run-limits (pod)
  "POD's CPU and memory limits, summed over its containers: (values cpu memory),
quantities as strings, or NIL where none is set."
  (let ((cpu nil) (memory nil))
    (loop for container across (gethash "containers" (gethash "spec" (gr8s.model:pod-to-object pod)) #())
          for limits = (gethash "limits" (gethash "resources" container (core-object)) (core-object))
          do (when (gethash "cpu" limits) (setf cpu (gethash "cpu" limits)))
             (when (gethash "memory" limits) (setf memory (gethash "memory" limits))))
    (values cpu memory)))

(defun gr8-run-namespace-object (pod namespace source-namespace)
  "The run namespace NAMESPACE for POD. It carries the owner annotations of POD's
namespace SOURCE-NAMESPACE (an object), so the user's own rules hold its Pods
(podster-tcr8), and Pod Security restricted."
  (let ((annotations (core-object +gr8-run-uid-annotation+ (gr8s.model:pod-uid pod)
                                  +gr8-run-source-annotation+ (gr8s.model:pod-namespace pod)))
        (source (gethash "annotations" (gethash "metadata" source-namespace) (core-object))))
    (dolist (key (list gr8s.resources::+gr8-owner-annotation+ gr8s.resources::+gr8-owner-uid-annotation+
                       gr8s.resources::+gr8-owner-gids-annotation+))
      (when (gethash key source)
        (setf (gethash key annotations) (gethash key source))))
    (core-object
     "apiVersion" "v1" "kind" "Namespace"
     "metadata" (core-object
                 "name" namespace
                 "labels" (core-object "app.kubernetes.io/managed-by" "gr8"
                                       +gr8-run-label+ (gr8s.model:pod-name pod)
                                       "pod-security.kubernetes.io/enforce" "restricted")
                 "annotations" annotations))))

(defun gr8-run-objects (pod namespace)
  "The objects in run namespace NAMESPACE for POD, as (resource namespace object):
the agent's ServiceAccount, its Role and binding (the run's user is bound too, to see
what the agent made), a quota of the run's own CPU and memory, and defaults for a Pod
that names none."
  (let ((labels (core-object "app.kubernetes.io/managed-by" "gr8" +gr8-run-label+ (gr8s.model:pod-name pod)))
        (verbs +gr8-user-namespace-verbs+))
    (flet ((meta (name)
             (core-object "name" name "namespace" namespace "labels" (gr8s.resources::copy-core-object labels)))
           (rule (groups resources verbs)
             (core-object "apiGroups" groups "resources" resources "verbs" verbs)))
      (multiple-value-bind (cpu memory) (gr8-run-limits pod)
        (let ((hard (core-object "pods" +gr8-run-pod-limit+)))
          (when cpu (setf (gethash "requests.cpu" hard) cpu (gethash "limits.cpu" hard) cpu))
          (when memory (setf (gethash "requests.memory" hard) memory (gethash "limits.memory" hard) memory))
          (list
           (list "serviceaccounts" namespace
                 (core-object "apiVersion" "v1" "kind" "ServiceAccount" "metadata" (meta +gr8-run-account+)
                              "automountServiceAccountToken" nil))
           (list "roles" namespace
                 (core-object "apiVersion" "rbac.authorization.k8s.io/v1" "kind" "Role" "metadata" (meta +gr8-run-account+)
                              "rules" (vector (rule #("") #("pods" "services" "configmaps" "secrets"
                                                            "persistentvolumeclaims")
                                                    verbs)
                                              (rule #("") #("pods/log" "events") #("get" "list" "watch"))
                                              (rule #("") #("pods/exec" "pods/portforward" "pods/attach") #("get" "create"))
                                              (rule #("apps") #("deployments" "statefulsets" "replicasets"
                                                                "daemonsets")
                                                    verbs)
                                              (rule #("batch") #("jobs" "cronjobs") verbs)
                                              (rule #("") #("resourcequotas" "limitranges") #("get" "list")))))
           (list "rolebindings" namespace
                 (core-object "apiVersion" "rbac.authorization.k8s.io/v1" "kind" "RoleBinding" "metadata" (meta +gr8-run-account+)
                              "subjects" (vector (core-object "kind" "ServiceAccount" "name" +gr8-run-account+
                                                              "namespace" namespace))
                              "roleRef" (core-object "apiGroup" "rbac.authorization.k8s.io" "kind" "Role"
                                                     "name" +gr8-run-account+)))
           (list "resourcequotas" namespace
                 (core-object "apiVersion" "v1" "kind" "ResourceQuota" "metadata" (meta "run")
                              "spec" (core-object "hard" hard)))
           (list "limitranges" namespace
                 (core-object "apiVersion" "v1" "kind" "LimitRange" "metadata" (meta "run")
                              "spec" (core-object
                                      "limits" (vector (core-object "type" "Container"
                                                                    "default" (core-object "cpu" "500m" "memory" "512Mi")
                                                                    "defaultRequest" (core-object "cpu" "100m" "memory" "128Mi"))))))))))))

(defun gr8-run-user-binding (namespace owner)
  "The RoleBinding giving the run's user OWNER (gr8:USER) the agent's Role in NAMESPACE."
  (list "rolebindings" namespace
        (core-object "apiVersion" "rbac.authorization.k8s.io/v1" "kind" "RoleBinding"
                     "metadata" (core-object "name" "gr8s:owner" "namespace" namespace
                                             "labels" (core-object "app.kubernetes.io/managed-by" "gr8"))
                     "subjects" (vector (core-object "kind" "User" "apiGroup" "rbac.authorization.k8s.io" "name" owner))
                     "roleRef" (core-object "apiGroup" "rbac.authorization.k8s.io" "kind" "Role"
                                            "name" +gr8-run-account+))))

(defun gr8-run-allowed-hosts (store pod)
  "The names the ClusterNetworkPolicies selecting run POD alone (by gr8s.io/gr8-run)
let it reach. Only one whose subject names POD's own namespace counts: tenancy
admission lets no gr8 user write one for a namespace not theirs, so another user's,
naming the same run, can't widen it (podster-g4nm.5)."
  (let ((hosts nil))
    (dolist (policy (gr8s.resources::list-core-resources store "clusternetworkpolicies"))
      (let* ((spec (gethash "spec" policy (core-object)))
             (pods (gethash "pods" (gethash "subject" spec (core-object)) (core-object)))
             (selector (gethash "matchLabels" (gethash "podSelector" pods (core-object)) (core-object))))
        (when (and (equal (gr8s.model:pod-name pod) (gethash +gr8-run-label+ selector))
                   (equal (gr8s.model:pod-namespace pod)
                          (gr8s.resources::%gr8-object-namespace "clusternetworkpolicies" policy)))
          (loop for rule across (gethash "egress" spec #())
                when (equal "Accept" (gethash "action" rule))
                  do (loop for peer across (gethash "to" rule #())
                           do (loop for name across (gethash "domainNames" peer #())
                                    do (pushnew name hosts :test #'equal)))))))
    ;; The API's name is the sandbox's alone: only its proxy relays it.
    (sort (remove gr8s.network::+gr8-run-api-host+ hosts :test #'equal) #'string<)))

(defun gr8-run-network-policies (store pod namespace)
  "The ClusterNetworkPolicies for run POD's namespace NAMESPACE: its Pods may reach
each other and what the run may, and nothing else; the run's sandbox may reach them."
  (let ((labels (core-object "app.kubernetes.io/managed-by" "gr8" +gr8-run-label+ (gr8s.model:pod-name pod)))
        (in-namespace (core-object "matchLabels" (core-object "kubernetes.io/metadata.name" namespace)))
        (hosts (gr8-run-allowed-hosts store pod)))
    (list
     (core-object
      "apiVersion" "policy.networking.k8s.io/v1alpha2" "kind" "ClusterNetworkPolicy"
      "metadata" (core-object "name" namespace "labels" (gr8s.resources::copy-core-object labels))
      "spec" (core-object
              "tier" "Admin" "priority" 10
              "subject" (core-object "namespaces" in-namespace)
              "egress" (concatenate
                        'vector
                        (vector (core-object "name" "gr8-run-namespace" "action" "Accept"
                                             "to" (vector (core-object "namespaces" in-namespace))))
                        (when hosts
                          (vector (core-object "name" "gr8-run-allow" "action" "Accept"
                                               "to" (vector (core-object "domainNames" (coerce hosts 'vector))))))
                        (vector (core-object "name" "gr8-run-deny" "action" "Deny"
                                             "to" (vector (core-object "networks" (vector "0.0.0.0/0" "::/0"))))))))
     (core-object
      "apiVersion" "policy.networking.k8s.io/v1alpha2" "kind" "ClusterNetworkPolicy"
      "metadata" (core-object "name" (concatenate 'string namespace "-sandbox")
                              "labels" (gr8s.resources::copy-core-object labels))
      "spec" (core-object
              "tier" "Admin" "priority" 10
              "subject" (core-object "pods" (core-object
                                             "namespaceSelector" (core-object "matchLabels" (core-object "kubernetes.io/metadata.name" (gr8s.model:pod-namespace pod)))
                                             "podSelector" (core-object "matchLabels" (core-object +gr8-run-label+ (gr8s.model:pod-name pod)))))
              "egress" (vector (core-object "name" "gr8-run-namespace" "action" "Accept"
                                            "to" (vector (core-object "namespaces" in-namespace)))))))))

(defun gr8-run-credential-name (pod) (concatenate 'string (gr8s.model:pod-name pod) "-cluster"))

(defun gr8-run-credential (store pod namespace)
  "The Secret, in run POD's own namespace, holding a token for NAMESPACE's agent account,
and the SecurityProfile injecting it into the run's requests to +GR8-RUN-API-HOST+; or
NIL while the account doesn't exist. The token is renewed a day before it ends."
  (let* ((account (ignore-errors (gr8s.resources::get-core-resource store "serviceaccounts" namespace +gr8-run-account+)))
         (name (gr8-run-credential-name pod))
         (current (ignore-errors (gr8s.resources::get-core-resource store "secrets" (gr8s.model:pod-namespace pod) name)))
         (annotations (and current (gethash "annotations" (gethash "metadata" current) (core-object))))
         (expiry (and annotations (parse-integer (gethash "gr8s.io/expires" annotations "") :junk-allowed t)))
         (account-uid (and account (gethash "uid" (gethash "metadata" account))))
         (labels (core-object "app.kubernetes.io/managed-by" "gr8" +gr8-run-label+ (gr8s.model:pod-name pod)))
         (owner (vector (core-object "apiVersion" "v1" "kind" "Pod" "name" (gr8s.model:pod-name pod) "uid" (gr8s.model:pod-uid pod)
                                     "blockOwnerDeletion" t))))
    (when account
      (let ((secret
              (unless (and current expiry
                           (equal account-uid (gethash "gr8s.io/account-uid" annotations))
                           (> expiry (+ (gr8s.resources::unix-time-now) (* 24 60 60))))
                  (multiple-value-bind (token expires)
                      (gr8s.resources::mint-service-account-token store account :seconds +gr8-run-token-seconds+)
                    (core-object "apiVersion" "v1" "kind" "Secret" "type" "Opaque"
                                 "metadata" (core-object "name" name "namespace" (gr8s.model:pod-namespace pod)
                                                         "labels" (gr8s.resources::copy-core-object labels)
                                                         "annotations" (core-object "gr8s.io/expires" (princ-to-string expires)
                                                                                    "gr8s.io/account-uid" account-uid)
                                                         "ownerReferences" owner)
                                 "stringData" (core-object "token" token
                                                           ;; The node's proxy verifies the API against it.
                                                           "ca.crt" (or (getf (gr8s.resources::pod-store-in-cluster-config store) :ca-pem) "")))))))
        (list
         ;; A token still good for a day is kept, not minted again.
         (and secret (list "secrets" (gr8s.model:pod-namespace pod) secret))
         (list "securityprofiles" (gr8s.model:pod-namespace pod)
               (core-object
                "apiVersion" "agents.kruise.io/v1alpha1" "kind" "SecurityProfile"
                "metadata" (core-object "name" name "namespace" (gr8s.model:pod-namespace pod)
                                        "labels" (gr8s.resources::copy-core-object labels)
                                        "ownerReferences" owner)
                "spec" (core-object
                        "selector" (core-object "matchLabels" (core-object +gr8-run-label+ (gr8s.model:pod-name pod)))
                        "rules" (vector
                                 (core-object
                                  "name" "gr8-run-cluster"
                                  "match" (vector (core-object "domains" (vector gr8s.network::+gr8-run-api-host+)
                                                               "schemes" (vector "https")))
                                  "actions" (core-object
                                             "tokenTransformation"
                                             (core-object "type" "ApiKey" "failStrategy" "Block"
                                                          "credentialRef" (core-object "secret" (core-object "name" name "key" "token"))
                                                          "apiKey" (core-object
                                                                    "targetHeaders" (core-object "names" (vector "authorization"))
                                                                    "value" (core-object "template" "Bearer {{ .Token }}"))))))))))))))

(defun gr8-run-live-p (pod)
  "Whether run POD still runs: not deleted, not finished."
  (let ((object (gr8s.model:pod-to-object pod)))
    (and (null (gethash "deletionTimestamp" (gethash "metadata" object)))
         (not (member (gethash "phase" (gethash "status" object (core-object))) '("Succeeded" "Failed")
                      :test #'equal)))))

(defun reconcile-gr8-run-namespaces (store)
  "Make each live gr8 run's namespace and what's in it, and delete those whose run is
gone, with their cluster-scoped network policies."
  (let ((wanted (make-hash-table :test #'equal)))
    (dolist (pod (gr8s.store:list-pods store))
      (when (and (gr8-run-pod-p pod) (gr8-run-live-p pod))
        (let* ((namespace (gr8-run-namespace-name (gr8s.model:pod-name pod)))
               (source (ignore-errors (gr8s.resources::get-core-resource store "namespaces" nil (gr8s.model:pod-namespace pod))))
               (existing (ignore-errors (gr8s.resources::get-core-resource store "namespaces" nil namespace)))
               (existing-uid (and existing (gethash +gr8-run-uid-annotation+
                                                    (gethash "annotations" (gethash "metadata" existing) (core-object))))))
          ;; A namespace of this name from another run, or terminating, waits its turn.
          ;; A run Pod inside a run's namespace gets none.
          (when (and source (gr8-run-source-namespace-p source)
                     (or (null existing)
                         (and (equal existing-uid (gr8s.model:pod-uid pod))
                              (null (gethash "deletionTimestamp" (gethash "metadata" existing))))))
            (setf (gethash namespace wanted) t)
            (gr8-apply-object store "namespaces" nil (gr8-run-namespace-object pod namespace source))
            (loop for (resource object-namespace object) in (gr8-run-objects pod namespace)
                  do (gr8-apply-object store resource object-namespace object))
            (let ((owner (gethash gr8s.resources::+gr8-owner-annotation+
                                  (gethash "annotations" (gethash "metadata" source) (core-object)))))
              (when owner
                (destructuring-bind (resource object-namespace object) (gr8-run-user-binding namespace owner)
                  (gr8-apply-object store resource object-namespace object))))
            (dolist (policy (gr8-run-network-policies store pod namespace))
              (gr8-apply-object store "clusternetworkpolicies" nil policy))
            (loop for (resource object-namespace object) in (remove nil (gr8-run-credential store pod namespace))
                  do (gr8-apply-object store resource object-namespace object))))))
    ;; A run that's gone takes its namespace (and, cascading, its account and tokens)
    ;; and its cluster-scoped policies with it. Its Secret and SecurityProfile go with
    ;; its Pod, which owns them.
    (dolist (namespace (gr8s.resources::list-core-resources store "namespaces"))
      (let* ((metadata (gethash "metadata" namespace))
             (name (gethash "name" metadata)))
        (when (and (gethash +gr8-run-uid-annotation+ (gethash "annotations" metadata (core-object)))
                   (equal "gr8" (gethash "app.kubernetes.io/managed-by" (gethash "labels" metadata (core-object))))
                   (not (gethash name wanted)))
          (dolist (policy (list name (concatenate 'string name "-sandbox")))
            (ignore-errors (gr8s.resources::delete-core-resource store "clusternetworkpolicies" nil policy)))
          (unless (gethash "deletionTimestamp" metadata)
            (ignore-errors (gr8s.resources::delete-core-resource store "namespaces" nil name))))))))
