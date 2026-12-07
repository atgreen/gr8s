;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Verify Kubernetes Pod Security Admission profiles, namespace modes,
;;;; version selection, exemptions, and warning behavior.

(in-package #:gr8s/tests)

(def-suite pod-security-admission :in gr8s)
(in-suite pod-security-admission)

(defun psa-pod (&rest security-fields)
  (gr8s.resources::core-object
   "apiVersion" "v1" "kind" "Pod"
   "metadata" (gr8s.resources::core-object "name" "p" "namespace" "team")
   "spec" (gr8s.resources::core-object
           "containers" (vector (gr8s.resources::core-object
                                  "name" "c" "image" "example"
                                  "securityContext" (apply #'gr8s.resources::core-object security-fields))))))

(test pod-security-profiles-follow-upstream-boundaries
  (let ((privileged (psa-pod "privileged" t)))
    (is (null (gr8s.apiserver::pod-security-violations "privileged" "latest" privileged)))
    (is (find "privileged" (gr8s.apiserver::pod-security-violations "baseline" "latest" privileged)
              :test #'search)))
  (let ((restricted (psa-pod "allowPrivilegeEscalation" nil "runAsNonRoot" t
                             "capabilities" (gr8s.resources::core-object "drop" #("ALL"))
                             "seccompProfile" (gr8s.resources::core-object "type" "RuntimeDefault"))))
    (is (null (gr8s.apiserver::pod-security-violations "restricted" "latest" restricted)))))

(test restricted-requires-explicitly-disabled-privilege-escalation
  (let ((violations (gr8s.apiserver::pod-security-violations
                     "restricted" "latest"
                     (psa-pod "runAsNonRoot" t
                              "capabilities" (gr8s.resources::core-object "drop" #("ALL"))
                              "seccompProfile" (gr8s.resources::core-object "type" "RuntimeDefault")))))
    (is (find "allowPrivilegeEscalation" violations :test #'search))))

(test pod-security-version-selects-versioned-checks
  (let* ((pod (psa-pod))
         (spec (gethash "spec" pod))
         (container (aref (gethash "containers" spec) 0)))
    (setf (gethash "livenessProbe" container)
          (gr8s.resources::core-object "httpGet" (gr8s.resources::core-object "port" 80 "host" "127.0.0.1")))
    (is (null (gr8s.apiserver::pod-security-violations "baseline" "v1.33" pod)))
    (is (find "host" (gr8s.apiserver::pod-security-violations "baseline" "v1.34" pod)
              :test #'search))))

(test pod-security-versioned-policy-fixtures-match-upstream-boundaries
  (labels ((violates-p (text level version pod)
             (find text (gr8s.apiserver::pod-security-violations level version pod) :test #'search))
           (pod-security (pod)
             (let ((spec (gethash "spec" pod)))
               (or (gethash "securityContext" spec)
                   (setf (gethash "securityContext" spec) (gr8s.resources::core-object))))))
    (let ((pod (psa-pod)))
      (setf (gethash "seLinuxOptions" (pod-security pod))
            (gr8s.resources::core-object "type" "container_engine_t"))
      (is (violates-p "SELinux type" "baseline" "v1.30" pod))
      (is-false (violates-p "SELinux type" "baseline" "v1.31" pod))
      (setf (gethash "user" (gethash "seLinuxOptions" (pod-security pod))) "custom")
      (is (violates-p "SELinux user" "baseline" "v1.31" pod)))
    (let ((pod (psa-pod)))
      (setf (gethash "sysctls" (pod-security pod))
            (vector (gr8s.resources::core-object "name" "net.ipv4.tcp_rmem")))
      (is (violates-p "unsafe sysctl" "baseline" "v1.31" pod))
      (is-false (violates-p "unsafe sysctl" "baseline" "v1.32" pod))
      (setf (gethash "name" (aref (gethash "sysctls" (pod-security pod)) 0))
            "net.ipv4.tcp_slow_start_after_idle")
      (is (violates-p "unsafe sysctl" "baseline" "v1.36" pod))
      (is-false (violates-p "unsafe sysctl" "baseline" "v1.37" pod)))
    (let* ((pod (psa-pod))
           (container (aref (gethash "containers" (gethash "spec" pod)) 0)))
      (setf (gethash "lifecycle" container)
            (gr8s.resources::core-object
             "preStop" (gr8s.resources::core-object
                        "tcpSocket" (gr8s.resources::core-object "port" 80 "host" "127.0.0.1"))))
      (is-false (violates-p "host" "baseline" "v1.33" pod))
      (is (violates-p "host" "baseline" "v1.34" pod)))
    (let* ((pod (psa-pod "allowPrivilegeEscalation" nil
                         "capabilities" (gr8s.resources::core-object "drop" #("ALL"))
                         "seccompProfile" (gr8s.resources::core-object "type" "RuntimeDefault")
                         "runAsUser" 0))
           (spec (gethash "spec" pod)))
      (setf (gethash "hostUsers" spec) nil)
      (is (violates-p "runAsNonRoot" "restricted" "v1.34" pod))
      (is (violates-p "runAsUser" "restricted" "v1.34" pod))
      (is-false (violates-p "runAsNonRoot" "restricted" "v1.35" pod))
      (is-false (violates-p "runAsUser" "restricted" "v1.35" pod)))
    (let ((pod (psa-pod "runAsNonRoot" t)))
      (is-false (violates-p "allowPrivilegeEscalation" "restricted" "v1.7" pod))
      (is (violates-p "allowPrivilegeEscalation" "restricted" "v1.8" pod)))))

(test pod-level-security-values-count-even-when-containers-override-them
  ;; Upstream checks Pod-level settings on their own, so a container's override doesn't hide them.
  (flet ((with-pod-security (pod &rest fields)
           (setf (gethash "securityContext" (gethash "spec" pod)) (apply #'gr8s.resources::core-object fields))
           pod)
         (violates-p (text level pod)
           (find text (gr8s.apiserver::pod-security-violations level "latest" pod) :test #'search))
         (restricted-container ()
           (psa-pod "allowPrivilegeEscalation" nil "runAsNonRoot" t "runAsUser" 1000
                    "capabilities" (gr8s.resources::core-object "drop" #("ALL"))
                    "seccompProfile" (gr8s.resources::core-object "type" "RuntimeDefault"))))
    (is (null (gr8s.apiserver::pod-security-violations "restricted" "latest" (restricted-container))))
    (is (violates-p "seccompProfile type Unconfined" "baseline"
                    (with-pod-security (restricted-container)
                      "seccompProfile" (gr8s.resources::core-object "type" "Unconfined"))))
    (is (violates-p "runAsNonRoot" "restricted" (with-pod-security (restricted-container) "runAsNonRoot" nil)))
    (is (violates-p "runAsUser" "restricted" (with-pod-security (restricted-container) "runAsUser" 0)))
    (is (violates-p "HostProcess" "baseline"
                    (with-pod-security (psa-pod) "windowsOptions" (gr8s.resources::core-object "hostProcess" t))))
    (is (violates-p "AppArmor" "baseline"
                    (with-pod-security (psa-pod) "appArmorProfile" (gr8s.resources::core-object "type" "Unconfined"))))
    (let ((annotated (psa-pod)))
      (setf (gethash "annotations" (gethash "metadata" annotated))
            (gr8s.resources::core-object "container.apparmor.security.beta.kubernetes.io/c" "unconfined"))
      (is (violates-p "AppArmor" "baseline" annotated))
      (setf (gethash "container.apparmor.security.beta.kubernetes.io/c" (gethash "annotations" (gethash "metadata" annotated)))
            "localhost/mine")
      (is (null (gr8s.apiserver::pod-security-violations "baseline" "latest" annotated))))
    ;; shareProcessNamespace shares only the Pod's own namespace, which baseline allows.
    (let ((shared (psa-pod)))
      (setf (gethash "shareProcessNamespace" (gethash "spec" shared)) t)
      (is (null (gr8s.apiserver::pod-security-violations "baseline" "latest" shared))))))

(test pod-security-namespace-labels-validate-create-and-update
  (let ((valid (gr8s.resources::core-object
                "metadata" (gr8s.resources::core-object
                            "labels" (gr8s.resources::core-object
                                      "pod-security.kubernetes.io/enforce" "restricted"
                                      "pod-security.kubernetes.io/enforce-version" "v1.34"))))
        (bad-level (gr8s.resources::core-object
                    "metadata" (gr8s.resources::core-object
                                "labels" (gr8s.resources::core-object
                                          "pod-security.kubernetes.io/enforce" "maximum"))))
        (bad-version (gr8s.resources::core-object
                      "metadata" (gr8s.resources::core-object
                                  "labels" (gr8s.resources::core-object
                                            "pod-security.kubernetes.io/warn-version" "1.34")))))
    (is-true (gr8s.apiserver::admit-pod-security-namespace "CREATE" valid))
    (signals gr8s.model::kubernetes-error
      (gr8s.apiserver::admit-pod-security-namespace "CREATE" bad-level))
    (signals gr8s.model::kubernetes-error
      (gr8s.apiserver::admit-pod-security-namespace "CREATE" bad-version))
    (is-true (gr8s.apiserver::admit-pod-security-namespace "UPDATE" bad-level bad-level))
    (signals gr8s.model::kubernetes-error
      (gr8s.apiserver::admit-pod-security-namespace "UPDATE" bad-version bad-level))))

(test namespace-write-path-enforces-pod-security-labels
  (with-temporary-store (store directory)
    (declare (ignore directory))
    (let ((gr8s.apiserver::*admission-controller* "pod-security-test"))
      (signals gr8s.model::kubernetes-error
        (gr8s.apiserver::admitted-create-core-resource
         store "namespaces"
         (gr8s.resources::core-object
          "metadata" (gr8s.resources::core-object
                      "name" "invalid"
                      "labels" (gr8s.resources::core-object
                                "pod-security.kubernetes.io/enforce" "maximum")))
         nil))
      (gr8s.apiserver::admitted-create-core-resource
       store "namespaces" (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "team")) nil)
      (signals gr8s.model::kubernetes-error
        (gr8s.apiserver::admitted-update-core-resource
         store "namespaces" nil "team"
         (lambda (namespace)
           (setf (gethash "labels" (gethash "metadata" namespace))
                 (gr8s.resources::core-object "pod-security.kubernetes.io/audit-version" "v2"))
           namespace))))))

(test pod-security-is-enforced-through-the-http-api
  (with-core-api (store path)
    (values store path)
    (check-core-status
     422 "/api/v1/namespaces" :method :post
     :object (gr8s.resources::core-object
              "apiVersion" "v1" "kind" "Namespace"
              "metadata" (gr8s.resources::core-object
                          "name" "bad"
                          "labels" (gr8s.resources::core-object
                                    "pod-security.kubernetes.io/enforce" "maximum"))))
    (check-core-status
     201 "/api/v1/namespaces" :method :post
     :object (gr8s.resources::core-object
              "apiVersion" "v1" "kind" "Namespace"
              "metadata" (gr8s.resources::core-object
                          "name" "team"
                          "labels" (gr8s.resources::core-object
                                    "pod-security.kubernetes.io/enforce" "baseline"
                                    "pod-security.kubernetes.io/warn" "restricted"))))
    (check-core-status 403 "/api/v1/namespaces/team/pods" :method :post
                       :object (psa-pod "privileged" t))
    (multiple-value-bind (body status headers)
        (drakma:http-request
         (core-api-url "/api/v1/namespaces/team/pods")
         :method :post :content-type "application/json"
         :content (com.inuoe.jzon:stringify (psa-pod)))
      (declare (ignore body))
      (is (= 201 status))
      (is (assoc :warning headers)))))

(test pod-security-namespace-modes-enforce-warn-and-exempt
  (with-temporary-store (store directory)
    (declare (ignore directory))
    (let ((gr8s.apiserver::*admission-controller* "pod-security-test"))
      (gr8s.resources::create-core-resource
       store "namespaces"
       (gr8s.resources::core-object
        "apiVersion" "v1" "kind" "Namespace"
        "metadata" (gr8s.resources::core-object
                    "name" "team" "labels"
                    (gr8s.resources::core-object
                     "pod-security.kubernetes.io/enforce" "baseline"
                     "pod-security.kubernetes.io/warn" "restricted"
                     "pod-security.kubernetes.io/audit" "restricted")))
       nil)
      (let ((attributes (gr8s.apiserver::admission-attributes-for store "CREATE" "pods" "team" "p"))
            (pod (psa-pod "privileged" t)))
        (signals gr8s.model::kubernetes-error
          (gr8s.apiserver::admit-pod-security store attributes pod)))
      (let* ((attributes (gr8s.apiserver::admission-attributes-for store "CREATE" "pods" "team" "p"))
             (pod (psa-pod))
             (gr8s.apiserver::*audit-annotations* (make-hash-table :test #'equal)))
        (gr8s.apiserver::admit-pod-security store attributes pod)
        (is (= 1 (length (gr8s.apiserver::admission-warnings attributes))))
        ;; Audit goes to the request's audit event, as upstream's annotations.
        (is (equal "baseline:latest" (gethash "pod-security.kubernetes.io/enforce-policy" gr8s.apiserver::*audit-annotations*)))
        (is (search "would violate PodSecurity \"restricted:latest\": "
                    (gethash "pod-security.kubernetes.io/audit-violations" gr8s.apiserver::*audit-annotations* ""))))
      (let ((gr8s.apiserver::*pod-security-exempt-namespaces* '("team"))
            (gr8s.apiserver::*audit-annotations* (make-hash-table :test #'equal)))
        (gr8s.apiserver::admit-pod-security
         store (gr8s.apiserver::admission-attributes-for store "CREATE" "pods" "team" "p") (psa-pod))
        (is (equal "namespace" (gethash "pod-security.kubernetes.io/exempt" gr8s.apiserver::*audit-annotations*))))
      (let ((gr8s.apiserver::*pod-security-exempt-namespaces* '("team")))
        (is (eq t (gr8s.apiserver::admit-pod-security
                   store (gr8s.apiserver::admission-attributes-for store "CREATE" "pods" "team" "p")
                   (psa-pod "privileged" t)))))
      (let* ((attributes (gr8s.apiserver::admission-attributes-for store "UPDATE" "pods" "team" "p"))
             (pod (psa-pod "privileged" t)))
        (signals gr8s.model::kubernetes-error
          (gr8s.apiserver::admit-pod-security store attributes pod)))
      (let* ((gr8s.apiserver::*pod-security-exempt-usernames* '("alice"))
             (attributes (gr8s.apiserver::admission-attributes-for store "CREATE" "pods" "team" "p")))
        (setf (gr8s.apiserver::admission-user-info attributes) (gr8s.resources::core-object "username" "alice"))
        (is-true (gr8s.apiserver::admit-pod-security store attributes (psa-pod "privileged" t))))
      (let* ((gr8s.apiserver::*pod-security-exempt-runtime-classes* '("trusted"))
             (attributes (gr8s.apiserver::admission-attributes-for store "CREATE" "pods" "team" "p"))
             (pod (psa-pod "privileged" t)))
        (setf (gethash "runtimeClassName" (gethash "spec" pod)) "trusted")
        (is-true (gr8s.apiserver::admit-pod-security store attributes pod))))))

;; KEP-2579: workload templates get warnings, a namespace label change warns about existing Pods,
;; and an update that leaves a Pod's spec alone isn't evaluated.
(test pod-security-warns-about-templates-and-existing-pods
  (with-core-api (store path)
    (values store path)
    (flet ((request (method url object &optional (type "application/json"))
             (multiple-value-bind (body status headers)
                 (drakma:http-request (core-api-url url) :method method :content-type type
                                      :content (com.inuoe.jzon:stringify object))
               (declare (ignore body))
               (values status (cdr (assoc :warning headers))))))
      (check-core-status 201 "/api/v1/namespaces" :method :post
                         :object (gr8s.resources::core-object
                                  "apiVersion" "v1" "kind" "Namespace"
                                  "metadata" (gr8s.resources::core-object
                                              "name" "team" "labels" (gr8s.resources::core-object
                                                                      "pod-security.kubernetes.io/warn" "baseline"))))
      ;; A Deployment whose template is privileged is admitted with a warning.
      (multiple-value-bind (status warning)
          (request :post "/apis/apps/v1/namespaces/team/deployments"
                   (gr8s.resources::core-object
                    "apiVersion" "apps/v1" "kind" "Deployment"
                    "metadata" (gr8s.resources::core-object "name" "web")
                    "spec" (gr8s.resources::core-object
                            "selector" (gr8s.resources::core-object "matchLabels" (gr8s.resources::core-object "app" "web"))
                            "template" (gr8s.resources::core-object
                                        "metadata" (gr8s.resources::core-object "labels" (gr8s.resources::core-object "app" "web"))
                                        "spec" (gethash "spec" (psa-pod "privileged" t))))))
        (is (= 201 status))
        (is (search "would violate PodSecurity baseline" (or warning ""))))
      ;; A privileged Pod, then an enforce label: the change warns about it.
      (check-core-status 201 "/api/v1/namespaces/team/pods" :method :post :object (psa-pod "privileged" t))
      (multiple-value-bind (status warning)
          (request :patch "/api/v1/namespaces/team"
                   (gr8s.resources::core-object "metadata" (gr8s.resources::core-object
                                                            "labels" (gr8s.resources::core-object
                                                                      "pod-security.kubernetes.io/enforce" "baseline")))
                   "application/merge-patch+json")
        (is (= 200 status))
        (is (search "existing pods in namespace" (or warning ""))))
      ;; The Pod predates the label: relabelling it is allowed, changing its spec is not.
      (is (= 200 (request :patch "/api/v1/namespaces/team/pods/p"
                          (gr8s.resources::core-object "metadata" (gr8s.resources::core-object
                                                                   "labels" (gr8s.resources::core-object "tier" "front")))
                          "application/merge-patch+json")))
      (is (= 403 (request :patch "/api/v1/namespaces/team/pods/p"
                          (gr8s.resources::core-object "spec" (gr8s.resources::core-object "activeDeadlineSeconds" 60))
                          "application/merge-patch+json"))))))

;; KEP-2579: a namespace's labels resolve to a policy as upstream's PolicyToEvaluate does.
(test pod-security-labels-resolve-with-upstream-fallbacks
  (flet ((policy (&rest labels)
           (multiple-value-bind (policy errors)
               (gr8s.apiserver::pod-security-policy
                (apply #'gr8s.resources::core-object
                       (loop for (key value) on labels by #'cddr
                             append (list (format nil "pod-security.kubernetes.io/~A" key) value))))
             (list (mapcar #'rest policy) (length errors)))))
    (is (equal '((("privileged" "latest") ("privileged" "latest") ("privileged" "latest")) 0) (policy)))
    ;; An invalid enforce level falls back to restricted; audit and warn fail open.
    (is (equal '((("restricted" "latest") ("privileged" "latest") ("privileged" "latest")) 1)
               (policy "enforce" "maximum")))
    (is (equal '((("privileged" "latest") ("privileged" "latest") ("privileged" "latest")) 2)
               (policy "audit" "maximum" "warn" "nope")))
    (is (equal '((("baseline" "latest") ("privileged" "latest") ("baseline" "latest")) 1)
               (policy "enforce" "baseline" "enforce-version" "v2")))
    ;; Warn follows a stricter explicit enforce level, and its version, unless set itself.
    (is (equal '((("baseline" "v1.30") ("privileged" "latest") ("baseline" "v1.30")) 0)
               (policy "enforce" "baseline" "enforce-version" "v1.30")))
    (is (equal '((("baseline" "latest") ("privileged" "latest") ("privileged" "latest")) 0)
               (policy "enforce" "baseline" "warn" "privileged")))))

(test pod-security-falls-back-to-restricted-for-a-stored-invalid-label
  ;; A namespace stored with an invalid enforce label (as before Pod Security admission) is
  ;; enforced at restricted, not refused outright.
  (with-temporary-store (store directory)
    (declare (ignore directory))
   (let ((gr8s.apiserver::*admission-controller* "pod-security-test"))
    (gr8s.resources::create-core-resource
     store "namespaces"
     (gr8s.resources::core-object
      "apiVersion" "v1" "kind" "Namespace"
      "metadata" (gr8s.resources::core-object
                  "name" "team" "labels" (gr8s.resources::core-object "pod-security.kubernetes.io/enforce" "maximum")))
     nil)
    (handler-case (progn (gr8s.apiserver::admit-pod-security
                          store (gr8s.apiserver::admission-attributes-for store "CREATE" "pods" "team" "p") (psa-pod))
                         (fail "a baseline-only Pod was admitted"))
      (gr8s.model::kubernetes-error (condition)
        (is (= 403 (gr8s.model::kubernetes-error-status-code condition)))
        (is (search "violates PodSecurity restricted" (princ-to-string condition)))))
    (is (eq t (gr8s.apiserver::admit-pod-security
               store (gr8s.apiserver::admission-attributes-for store "CREATE" "pods" "team" "p")
               (psa-pod "allowPrivilegeEscalation" nil "runAsNonRoot" t
                        "capabilities" (gr8s.resources::core-object "drop" #("ALL"))
                        "seccompProfile" (gr8s.resources::core-object "type" "RuntimeDefault"))))))))

(test pod-security-admission-configuration-sets-defaults-and-exemptions
  (let ((path (format nil "/tmp/gr8s-admission-~D.yaml" (random 1000000000)))
        (gr8s.apiserver::*pod-security-defaults* gr8s.apiserver::*pod-security-defaults*)
        (gr8s.apiserver::*pod-security-exempt-namespaces* nil)
        (gr8s.apiserver::*pod-security-exempt-usernames* nil)
        (gr8s.apiserver::*pod-security-exempt-runtime-classes* nil))
    (flet ((write-config (text) (with-open-file (out path :direction :output :if-exists :supersede) (write-string text out)))
           (load-config () (gr8s.apiserver::load-admission-control-config-file path)))
      (unwind-protect
           (progn
             (write-config "apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
- name: PodSecurity
  configuration:
    apiVersion: pod-security.admission.config.k8s.io/v1
    kind: PodSecurityConfiguration
    defaults:
      enforce: baseline
      warn: restricted
      warn-version: v1.30
    exemptions:
      usernames: [system:serviceaccount:kube-system:replicaset-controller]
      namespaces: [kube-system]
      runtimeClasses: [kata]
")
             (load-config)
             (is (equal '(("enforce" "baseline" "latest") ("audit" "privileged" "latest") ("warn" "restricted" "v1.30"))
                        gr8s.apiserver::*pod-security-defaults*))
             (is (equal '("kube-system") gr8s.apiserver::*pod-security-exempt-namespaces*))
             (is (equal '("kata") gr8s.apiserver::*pod-security-exempt-runtime-classes*))
             (is (equal '("system:serviceaccount:kube-system:replicaset-controller")
                        gr8s.apiserver::*pod-security-exempt-usernames*))
             ;; An unlabelled namespace gets the defaults.
             (is (equal '("baseline" "latest")
                        (multiple-value-list (gr8s.apiserver::pod-security-mode (gr8s.apiserver::pod-security-policy nil) "enforce"))))
             ;; An exempt namespace that sets a policy is warned that it is ignored.
             (is (equal "namespace \"kube-system\" is exempt from Pod Security, and the policy (enforce=restricted:latest) will be ignored"
                        (gr8s.apiserver::pod-security-exempt-namespace-warning
                         (gr8s.resources::core-object
                          "metadata" (gr8s.resources::core-object
                                      "name" "kube-system"
                                      "labels" (gr8s.resources::core-object "pod-security.kubernetes.io/enforce" "restricted"
                                                                            "pod-security.kubernetes.io/warn" "privileged"))))))
             ;; Invalid configurations are refused with upstream's field paths.
             (dolist (case '(("defaults:
      enforce: maximum" "defaults.enforce")
                             ("defaults:
      audit-version: v2" "defaults.audit-version")
                             ("exemptions:
      namespaces: [a, a]" "Duplicate value")
                             ("exemptions:
      usernames: ['']" "username must not be empty")
                             ("exemptions:
      runtimeClasses: [Not_A_Name]" "exemptions.runtimeClasses[0]")))
               (write-config (format nil "apiVersion: apiserver.config.k8s.io/v1
kind: AdmissionConfiguration
plugins:
- name: PodSecurity
  configuration:
    apiVersion: pod-security.admission.config.k8s.io/v1
    kind: PodSecurityConfiguration
    ~A
" (first case)))
               (handler-case (progn (load-config) (fail "~A was accepted" (second case)))
                 (error (condition) (is (search (second case) (princ-to-string condition)) "~A" condition)))))
        (ignore-errors (delete-file path))))))
