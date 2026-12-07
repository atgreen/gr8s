;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Exercise bootstrap resource discovery, durable scoped CRUD, optimistic
;;;; revisions and malformed RBAC policy rejection over the HTTP boundary.

(in-package #:gr8s/tests)
(def-suite bootstrap-resources :in gr8s)
(in-suite bootstrap-resources)

(defun bootstrap-fixtures ()
  "Return representative upstream Sonobuoy bootstrap objects and their URLs."
  (mapcar (lambda (fixture)
            (append (subseq fixture 0 3) (list (com.inuoe.jzon:parse (fourth fixture)))))
          '(
            ("/api/v1/namespaces" "namespaces" nil "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"sonobuoy\"}}")
            ("/api/v1/namespaces/sonobuoy/serviceaccounts" "serviceaccounts" "sonobuoy" "{\"apiVersion\":\"v1\",\"kind\":\"ServiceAccount\",\"metadata\":{\"name\":\"sonobuoy\"}}")
            ("/apis/rbac.authorization.k8s.io/v1/clusterroles" "clusterroles" nil "{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"ClusterRole\",\"metadata\":{\"name\":\"sonobuoy\"},\"rules\":[{\"apiGroups\":[\"*\"],\"resources\":[\"*\"],\"verbs\":[\"*\"]}]}")
            ("/apis/rbac.authorization.k8s.io/v1/clusterrolebindings" "clusterrolebindings" nil "{\"apiVersion\":\"rbac.authorization.k8s.io/v1\",\"kind\":\"ClusterRoleBinding\",\"metadata\":{\"name\":\"sonobuoy\"},\"roleRef\":{\"apiGroup\":\"rbac.authorization.k8s.io\",\"kind\":\"ClusterRole\",\"name\":\"sonobuoy\"},\"subjects\":[{\"kind\":\"ServiceAccount\",\"name\":\"sonobuoy\",\"namespace\":\"sonobuoy\"}]}")
            )))

(test bootstrap-objects-persist-and-use-their-proper-api-groups
  (with-core-api (store directory)
    (dolist (fixture (bootstrap-fixtures))
      (destructuring-bind (collection resource namespace object) fixture
        (let* ((created (check-core-status 201 collection :method :post :object object))
               (metadata (gethash "metadata" created))
               (url (concatenate 'string collection "/sonobuoy")))
          (is (stringp (gethash "uid" metadata)))
          (is (equal namespace (gethash "namespace" metadata)))
          (is (equal (gethash "apiVersion" object) (gethash "apiVersion" created)))
          (check-core-status 409 collection :method :post :object object)
          (is (equalp created (check-core-status 200 url)))
          (is (equalp created (gr8s.resources::get-core-resource (open-store directory) resource namespace "sonobuoy")))
          (let ((list (check-core-status 200 collection)))
            (is (= 1 (length (gethash "items" list))))
            (is (equal (gethash "apiVersion" object) (gethash "apiVersion" list))))
          (check-core-status 200 url :method :patch :content-type "application/merge-patch+json"
                             :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "labels" (gr8s.resources::core-object "updated" "yes"))))
          (check-core-status 409 url :method :put :object created))))
    (check-core-status 404 "/api/v1/clusterroles")
    (check-core-status 404 "/api/v1/namespaces/other/serviceaccounts/sonobuoy")
    (let* ((groups (check-core-status 200 "/apis"))
           (group (aref (gethash "groups" groups) 0)))
      (is (equal "rbac.authorization.k8s.io" (gethash "name" group))))
    (let ((discovery (check-core-status 200 "/apis/rbac.authorization.k8s.io/v1")))
      (is (= 4 (length (gethash "resources" discovery)))))))

(test bootstrap-validation-rejects-wrong-scope-invalid-policy-and-role-ref-changes
  (with-core-api (store directory)
    (values store directory)
    (dolist (fixture (bootstrap-fixtures))
      (check-core-status 201 (first fixture) :method :post :object (fourth fixture)))
    (let ((namespace (fourth (first (bootstrap-fixtures)))))
      (setf (gethash "namespace" (gethash "metadata" namespace)) "wrong")
      (check-core-status 400 "/api/v1/namespaces" :method :post :object namespace))
    (check-core-status 422 "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/sonobuoy"
                       :method :patch :content-type "application/merge-patch+json"
                       :object (gr8s.resources::core-object "roleRef" (gr8s.resources::core-object "name" "another-role")))
    (let ((role (fourth (third (bootstrap-fixtures)))))
      (setf (gethash "rules" role)
            (vector (gr8s.resources::core-object "verbs" #("get") "resources" #("pods"))))
      (check-core-status 422 "/apis/rbac.authorization.k8s.io/v1/clusterroles" :method :post :object role))))

(test node-api-reflects-registration-and-live-readiness
  (with-core-api (store directory)
    (values directory)
    (let ((node (gr8s.model::make-node-record :id "node-identity" :name "worker-a"
                                      :pod-cidr "10.88.0.0/24" :underlay-address "192.0.2.5")))
      (gr8s.controllers::register-node store node)
      (let ((object (check-core-status 200 "/api/v1/nodes/worker-a")))
        (is (equal "False" (gethash "status" (aref (gethash "conditions" (gethash "status" object)) 0)))))
      (gr8s.controllers::mark-node-ready store "worker-a" (get-universal-time))
      (let* ((list (check-core-status 200 "/api/v1/nodes"))
             (object (aref (gethash "items" list) 0)))
        (is (= 1 (length (gethash "items" list))))
        (is (equal "node-identity" (gethash "uid" (gethash "metadata" object))))
        (is (equal "True" (gethash "status" (aref (gethash "conditions" (gethash "status" object)) 0)))))
      (let ((list (check-core-status 200 "/api/v1/nodes" :parameters '(("fieldSelector" . "spec.unschedulable=false")))))
        (is (= 1 (length (gethash "items" list)))))
      (let ((list (check-core-status 200 "/api/v1/nodes" :parameters '(("fieldSelector" . "spec.unschedulable=true")))))
        (is (= 0 (length (gethash "items" list)))))
      (check-core-status 404 "/api/v1/nodes/absent"))))

(defun node-condition-of-type (object type)
  "Find the Node status condition of TYPE in a serialized Node OBJECT."
  (find type (gethash "conditions" (gethash "status" object))
        :test #'equal :key (lambda (condition) (gethash "type" condition))))

(test node-api-reports-pressure-conditions
  "A Node carries the standard kubelet pressure conditions, False when healthy and
True (with the kubelet reason) for a signal its heartbeat reported."
  (let ((node (gr8s.model::make-node-record :id "p" :name "pnode" :pod-cidr "10.88.1.0/24")))
    (let ((object (gr8s.resources::node-api-object node)))
      (dolist (type '("MemoryPressure" "DiskPressure" "PIDPressure"))
        (let ((condition (node-condition-of-type object type)))
          (is (not (null condition)) "~A condition is present" type)
          (is (equal "False" (gethash "status" condition))))))
    (setf (gr8s.model::node-record-memory-pressure node) t)
    (let ((condition (node-condition-of-type (gr8s.resources::node-api-object node) "MemoryPressure")))
      (is (equal "True" (gethash "status" condition)))
      (is (equal "KubeletHasInsufficientMemory" (gethash "reason" condition))))))

(test node-ready-condition-carries-its-transition-time
  "The Ready condition says when it last changed (clients such as Headlamp derive
a node's uptime from it): when the ready lease began, or, for a node that is not
ready, when it was last heard from."
  (let ((node (gr8s.model::make-node-record :id "t" :name "tnode" :pod-cidr "10.88.1.0/24"))
        (since (encode-universal-time 1 2 3 4 5 2026 0)))
    (flet ((transition () (gethash "lastTransitionTime"
                                   (node-condition-of-type (gr8s.resources::node-api-object node) "Ready"))))
      (is (null (transition)) "a node never heard from has no transition time")
      (setf (gr8s.model::node-record-ready-p node) t
            (gr8s.model::node-record-ready-since node) since
            (gr8s.model::node-record-last-heartbeat node) (+ since 600))
      (is (equal "2026-05-04T03:02:01Z" (transition)))
      (setf (gr8s.model::node-record-ready-p node) nil
            (gr8s.model::node-record-ready-since node) nil)
      (is (equal "2026-05-04T03:12:01Z" (transition))))))

(test node-pressure-conditions-carry-the-kubelets-messages
  (let ((node (gr8s.model::make-node-record :id "m" :name "mnode" :pod-cidr "10.88.1.0/24")))
    (flet ((message (type) (gethash "message" (node-condition-of-type (gr8s.resources::node-api-object node) type))))
      (is (equal "kubelet has sufficient memory available" (message "MemoryPressure")))
      (is (equal "kubelet has no disk pressure" (message "DiskPressure")))
      (is (equal "kubelet has sufficient PID available" (message "PIDPressure")))
      (setf (gr8s.model::node-record-memory-pressure node) t
            (gr8s.model::node-record-disk-pressure node) t
            (gr8s.model::node-record-pid-pressure node) t)
      (is (equal "kubelet has insufficient memory available" (message "MemoryPressure")))
      (is (equal "kubelet has disk pressure" (message "DiskPressure")))
      (is (equal "kubelet has insufficient PID available" (message "PIDPressure"))))))

(test note-node-pressure-updates-the-published-condition
  "A heartbeat's memory-pressure signal flips the Node's MemoryPressure condition
through the served API, and clears when the next heartbeat reports none."
  (with-core-api (store directory)
    (values directory)
    (gr8s.controllers::register-node
     store (gr8s.model::make-node-record :id "q" :name "qnode" :pod-cidr "10.88.2.0/24"))
    (gr8s.controllers::note-node-pressure store "qnode" t nil nil)
    (is (equal "True" (gethash "status"
                               (node-condition-of-type
                                (check-core-status 200 "/api/v1/nodes/qnode") "MemoryPressure"))))
    (gr8s.controllers::note-node-pressure store "qnode" nil nil nil)
    (is (equal "False" (gethash "status"
                                (node-condition-of-type
                                 (check-core-status 200 "/api/v1/nodes/qnode") "MemoryPressure"))))))

(defun discovery-entry (document name)
  "Return the entry for NAME in a legacy discovery DOCUMENT."
  (find name (gethash "resources" document) :test #'equal :key (lambda (entry) (gethash "name" entry))))

(test discovery-publishes-upstream-short-names-and-categories
  ;; Values read from kubernetes/kubernetes release-1.36 api/discovery.
  (with-core-api (store directory)
    (values store directory)
    (loop for (path name short-names categories)
            in '(("/api/v1" "namespaces" ("ns") nil)
                 ("/api/v1" "serviceaccounts" ("sa") nil)
                 ("/api/v1" "nodes" ("no") nil)
                 ("/api/v1" "pods" ("po") ("all"))
                 ("/api/v1" "services" ("svc") ("all"))
                 ("/api/v1" "replicationcontrollers" ("rc") ("all"))
                 ("/api/v1" "secrets" nil nil)
                 ("/api/v1" "events" ("ev") nil)
                 ("/apis/events.k8s.io/v1" "events" ("ev") nil)
                 ("/apis/apps/v1" "deployments" ("deploy") ("all"))
                 ("/apis/apps/v1" "statefulsets" ("sts") ("all"))
                 ("/apis/apps/v1" "controllerrevisions" nil nil)
                 ("/apis/batch/v1" "jobs" nil ("all"))
                 ("/apis/batch/v1" "cronjobs" ("cj") ("all"))
                 ("/apis/autoscaling/v1" "horizontalpodautoscalers" ("hpa") ("all"))
                 ("/apis/autoscaling/v2" "horizontalpodautoscalers" ("hpa") ("all"))
                 ("/apis/policy/v1" "poddisruptionbudgets" ("pdb") nil)
                 ("/apis/networking.k8s.io/v1" "ipaddresses" ("ip") nil)
                 ("/apis/networking.k8s.io/v1" "ingressclasses" nil nil)
                 ("/apis/storage.k8s.io/v1" "storageclasses" ("sc") nil)
                 ("/apis/scheduling.k8s.io/v1" "priorityclasses" ("pc") nil)
                 ("/apis/apiextensions.k8s.io/v1" "customresourcedefinitions" ("crd" "crds") ("api-extensions"))
                 ("/apis/apiregistration.k8s.io/v1" "apiservices" nil ("api-extensions"))
                 ("/apis/admissionregistration.k8s.io/v1" "validatingwebhookconfigurations" nil ("api-extensions")))
          do (let ((entry (discovery-entry (check-core-status 200 path) name)))
               (is (hash-table-p entry) "~A ~A is not served" path name)
               (is (equal short-names (coerce (gethash "shortNames" entry #()) 'list)) "~A ~A short names" path name)
               (is (equal categories (coerce (gethash "categories" entry #()) 'list)) "~A ~A categories" path name)
               (is (not (equal "" (gethash "singularName" entry))) "~A ~A singular name" path name)))))

(test every-named-discovery-resource-exists
  ;; A misspelled table entry would silently publish nothing.
  (loop for (resource) in gr8s.resources::*resource-discovery-names*
        do (is (or (member resource '("pods" "nodes" "apiservices" "componentstatuses") :test #'equal)
                   (assoc resource gr8s.resources::*stored-resource-types* :test #'equal))
               "~A is not a served resource" resource)))

(test collection-delete-discovery-matches-what-is-served
  (with-core-api (store directory)
    (values store directory)
    (flet ((verbs (path name) (coerce (gethash "verbs" (discovery-entry (check-core-status 200 path) name)) 'list)))
      ;; Served all along but undiscoverable, so clients fell back to deleting one by one.
      (is (member "deletecollection" (verbs "/apis/batch/v1" "jobs") :test #'equal))
      (is (member "deletecollection" (verbs "/apis/batch/v1" "cronjobs") :test #'equal))
      (is (member "deletecollection" (verbs "/apis/policy/v1" "poddisruptionbudgets") :test #'equal))
      (check-core-status 200 "/apis/batch/v1/namespaces/default/jobs" :method :delete)
      ;; As upstream: a Namespace cannot be deleted through its collection.
      (is (not (member "deletecollection" (verbs "/api/v1" "namespaces") :test #'equal))))))

(test core-discovery-has-no-resource-from-another-group
  (with-core-api (store directory)
    (values store directory)
    (let ((document (check-core-status 200 "/api/v1")))
      ;; A parentless subresource surfaced as a verbless top-level kind in aggregated discovery.
      (is (null (discovery-entry document "volumeattachments/status")))
      (loop for entry across (gethash "resources" document)
            for name = (gethash "name" entry)
            for slash = (position #\/ name)
            when slash
              do (is (discovery-entry document (subseq name 0 slash)) "~A has no parent" name))
      (dolist (name '("nodes/status" "namespaces/status" "namespaces/finalize" "pods/attach" "pods/exec" "pods/portforward" "serviceaccounts/token"))
        (is (discovery-entry document name) "~A is served but not discoverable" name)))))

(defun node-watch-names (events)
  "Return (type name) for Node watch EVENTS."
  (mapcar (lambda (event) (list (gethash "type" event) (gethash "name" (gethash "metadata" (gethash "object" event))))) events))

(test node-changes-clients-can-see-get-revisions-and-events
  (with-temporary-store (store directory)
    (values directory)
    (let ((start (gr8s.store::pod-store-pod-revision store)))
      (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "a" :name "worker-a" :pod-cidr "10.88.0.0/24"))
      (let ((registered (gr8s.model::node-record-resource-version (gr8s.controllers::get-node store "worker-a"))))
        (gr8s.controllers::mark-node-ready store "worker-a" 100)
        (let ((ready (gr8s.model::node-record-resource-version (gr8s.controllers::get-node store "worker-a"))))
          (is (> (parse-integer ready) (parse-integer registered)))
          ;; A later heartbeat renews the lease, which clients cannot see.
          (gr8s.controllers::mark-node-ready store "worker-a" 110)
          (is (equal ready (gr8s.model::node-record-resource-version (gr8s.controllers::get-node store "worker-a"))))))
      (gr8s.controllers::update-node-extended-resources store "worker-a" (gr8s.resources::core-object "example.com/gpu" "2"))
      (gr8s.controllers::mark-node-not-ready store "worker-a")
      (gr8s.controllers::mark-node-not-ready store "worker-a")
      (let ((events (gr8s.apiserver::node-watch-events store "" "" start)))
        (is (equal '(("ADDED" "worker-a") ("MODIFIED" "worker-a") ("MODIFIED" "worker-a") ("MODIFIED" "worker-a"))
                   (node-watch-names events)))
        (is (apply #'< (mapcar (lambda (event) (parse-integer (gethash "resourceVersion" (gethash "metadata" (gethash "object" event)))))
                               events)))
        (is (equal "False" (gethash "status" (aref (gethash "conditions" (gethash "status" (gethash "object" (fourth events)))) 0)))))
      ;; Resuming returns exactly what came later.
      (let ((revision (gr8s.store::pod-store-pod-revision store)))
        (is (null (gr8s.apiserver::node-watch-events store "" "" revision)))
        (gr8s.controllers::mark-node-ready store "worker-a" 120)
        (is (equal '(("MODIFIED" "worker-a")) (node-watch-names (gr8s.apiserver::node-watch-events store "" "" revision))))))))

(test node-revisions-survive-restart-and-old-revisions-expire
  (with-temporary-store (store directory)
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "a" :name "worker-a" :pod-cidr "10.88.0.0/24"))
    (gr8s.controllers::mark-node-ready store "worker-a" 100)
    (let* ((before (parse-integer (gr8s.model::node-record-resource-version (gr8s.controllers::get-node store "worker-a"))))
           (reopened (open-store directory)))
      (is (= before (parse-integer (gr8s.model::node-record-resource-version (gr8s.controllers::get-node reopened "worker-a")))))
      (is (>= (gr8s.store::pod-store-pod-revision reopened) before))
      ;; The journal is memory-only, so a client from before the restart must relist.
      (is (= 410 (handler-case (progn (gr8s.apiserver::node-list-page reopened "" "" (write-to-string (1- before))) 0)
                   (kubernetes-error (condition) (gr8s.model::kubernetes-error-status-code condition))))))))

(test node-selectors-turn-leaving-the-selection-into-a-deletion
  (with-core-api (store directory)
    (values directory)
    (check-core-status 201 "/api/v1/nodes" :method :post
      :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Node"
                                 "metadata" (gr8s.resources::core-object "name" "api-a" "labels" (gr8s.resources::core-object "set" "one"))))
    (let ((revision (gr8s.store::pod-store-pod-revision store)))
      (is (= 1 (length (gethash "items" (check-core-status 200 "/api/v1/nodes" :parameters '(("labelSelector" . "set=one")))))))
      (check-core-status 200 "/api/v1/nodes/api-a" :method :patch :content-type "application/merge-patch+json"
        :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "labels" (gr8s.resources::core-object "set" "two"))))
      (is (= 0 (length (gethash "items" (check-core-status 200 "/api/v1/nodes" :parameters '(("labelSelector" . "set=one")))))))
      (is (equal '(("DELETED" "api-a")) (node-watch-names (gr8s.apiserver::node-watch-events store "set=one" "" revision))))
      (is (equal '(("ADDED" "api-a")) (node-watch-names (gr8s.apiserver::node-watch-events store "set=two" "" revision))))
      (is (equal '(("MODIFIED" "api-a")) (node-watch-names (gr8s.apiserver::node-watch-events store "" "metadata.name=api-a" revision)))))))

;; KEP-365: Node lists page with limit and continue, as other lists do.
(test node-lists-page-with-limit-and-continue
  (with-core-api (store directory)
    (values directory)
    ;; Continue tokens are signed with the key the first core write chooses.
    (gr8s.resources::create-core-resource store "namespaces"
                                          (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "paging"))
                                          nil)
    (loop for name in '("worker-c" "worker-a" "worker-b")
          for i from 0
          do (gr8s.controllers::register-node store (gr8s.model::make-node-record :id name :name name
                                                                                  :pod-cidr (format nil "10.88.~D.0/24" i))))
    (flet ((names (list) (map 'list (lambda (node) (gethash "name" (gethash "metadata" node))) (gethash "items" list))))
      (let* ((first (check-core-status 200 "/api/v1/nodes" :parameters '(("limit" . "2"))))
             (token (gethash "continue" (gethash "metadata" first))))
        (is (equal '("worker-a" "worker-b") (names first)))
        (is (stringp token))
        (is (eql 1 (gethash "remainingItemCount" (gethash "metadata" first))) "an unselected page counts what remains")
        (let ((second (check-core-status 200 "/api/v1/nodes" :parameters `(("limit" . "2") ("continue" . ,token)))))
          (is (equal '("worker-c") (names second)))
          (is (null (gethash "continue" (gethash "metadata" second))))
          (is (equal (gethash "resourceVersion" (gethash "metadata" first))
                     (gethash "resourceVersion" (gethash "metadata" second))))))
      (is (= 3 (length (gethash "items" (check-core-status 200 "/api/v1/nodes")))))
      (check-core-status 400 "/api/v1/nodes" :parameters '(("limit" . "-1"))))))

;; KEP-365: APIService lists page with limit and continue, and Pod pages count what remains.
(test apiservice-and-pod-lists-page-with-limit-and-continue
  (with-core-api (store directory)
    (values directory)
    (gr8s.resources::create-core-resource store "namespaces"
                                          (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "paging"))
                                          nil)
    (flet ((names (list) (map 'list (lambda (item) (gethash "name" (gethash "metadata" item))) (gethash "items" list))))
      (let* ((all (names (check-core-status 200 "/apis/apiregistration.k8s.io/v1/apiservices")))
             (first (check-core-status 200 "/apis/apiregistration.k8s.io/v1/apiservices" :parameters '(("limit" . "2"))))
             (token (gethash "continue" (gethash "metadata" first))))
        (is (> (length all) 3))
        (is (equal (subseq all 0 2) (names first)))
        (is (eql (- (length all) 2) (gethash "remainingItemCount" (gethash "metadata" first))))
        (let ((rest (check-core-status 200 "/apis/apiregistration.k8s.io/v1/apiservices"
                                       :parameters `(("limit" . "1000") ("continue" . ,token)))))
          (is (equal (subseq all 2) (names rest)))
          (is (null (gethash "continue" (gethash "metadata" rest))))))
      (check-core-status 400 "/apis/apiregistration.k8s.io/v1/apiservices" :parameters '(("limit" . "x")))
      (dolist (name '("p1" "p2" "p3"))
        (create-pod store (parse-pod (format nil "{\"apiVersion\":\"v1\",\"kind\":\"Pod\",\"metadata\":{\"name\":\"~A\",\"namespace\":\"paging\"},\"spec\":{\"containers\":[{\"name\":\"c\",\"image\":\"busybox\"}]}}" name))))
      (let ((first (check-core-status 200 "/api/v1/namespaces/paging/pods" :parameters '(("limit" . "1")))))
        (is (equal '("p1") (names first)))
        (is (eql 2 (gethash "remainingItemCount" (gethash "metadata" first))))))))

(test node-list-and-watch-share-a-revision-over-http
  (with-core-api (store directory)
    (values directory)
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "a" :name "worker-a" :pod-cidr "10.88.0.0/24"))
    (let* ((list (check-core-status 200 "/api/v1/nodes"))
           (revision (gethash "resourceVersion" (gethash "metadata" list))))
      (is (equal "NodeList" (gethash "kind" list)))
      ;; KEP-3619: a node that runs Pods advertises supplementalGroupsPolicy.
      (is (eq t (gethash "supplementalGroupsPolicy"
                         (gethash "features" (gethash "status" (aref (gethash "items" list) 0))))))
      (is (= (gr8s.store::pod-store-pod-revision store) (parse-integer revision)))
      (let ((verbs (coerce (gethash "verbs" (discovery-entry (check-core-status 200 "/api/v1") "nodes")) 'list)))
        (is (equal '("create" "delete" "deletecollection" "get" "list" "patch" "update" "watch") verbs)))
      (sb-sys:with-deadline (:seconds 10)
        (multiple-value-bind (stream code)
            (drakma:http-request (core-api-url "/api/v1/nodes") :want-stream t
                                 :parameters `(("watch" . "true") ("resourceVersion" . ,revision) ("timeoutSeconds" . "3")))
          (unwind-protect
               (progn
                 (is (= 200 code))
                 (gr8s.controllers::mark-node-ready store "worker-a" 100)
                 (let ((event (read-template-watch-event stream)))
                   (is (equal "MODIFIED" (gethash "type" event)))
                   (is (equal "True" (gethash "status" (aref (gethash "conditions" (gethash "status" (gethash "object" event))) 0))))))
            (close stream))))
      (check-core-status 400 "/api/v1/nodes" :parameters '(("watch" . "true") ("resourceVersion" . "not-a-number")))
      (check-core-status 504 "/api/v1/nodes" :parameters '(("watch" . "true") ("resourceVersion" . "999999"))))))

(test node-delete-collection-removes-api-nodes-and-revokes-agent-nodes
  (with-core-api (store directory)
    (values directory)
    (flet ((node (name label)
             (check-core-status 201 "/api/v1/nodes" :method :post
               :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Node"
                                          "metadata" (gr8s.resources::core-object "name" name "labels" (gr8s.resources::core-object "set" label))))))
      (node "api-a" "one")
      (node "api-b" "one")
      (node "api-c" "two"))
    (let ((revision (gr8s.store::pod-store-pod-revision store)))
      (check-core-status 200 "/api/v1/nodes" :method :delete :parameters '(("labelSelector" . "set=one")))
      (is (null (ignore-errors (gr8s.controllers::get-node store "api-a"))))
      (is (gr8s.controllers::get-node store "api-c"))
      (is (equal '(("DELETED" "api-a") ("DELETED" "api-b")) (node-watch-names (gr8s.apiserver::node-watch-events store "" "" revision)))))
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "a" :name "worker-a" :pod-cidr "10.88.0.0/24"))
    ;; A dry run changes nothing, not even a revocation.
    (check-core-status 200 "/api/v1/nodes" :method :delete :parameters '(("dryRun" . "All")))
    (is (gr8s.controllers::get-node store "worker-a"))
    (is (null (gr8s.resources::node-certificate-revoked-through store "worker-a")))
    ;; An agent's Node goes too, its certificates revoked first.
    (check-core-status 200 "/api/v1/nodes" :method :delete)
    (is (null (ignore-errors (gr8s.controllers::get-node store "api-c"))))
    (is (null (ignore-errors (gr8s.controllers::get-node store "worker-a"))))
    (is (integerp (gr8s.resources::node-certificate-revoked-through store "worker-a")))
    (is (null (gr8s.resources::node-certificate-revoked-through store "api-a"))
        "a Node created through the API has no certificates to revoke")))

(test apiservices-watch-follows-custom-resource-versions
  (with-crd-api (store directory)
    (values directory)
    ;; Revision 0 would mean "any", so give the list a real one to resume from.
    (gr8s.resources::create-core-resource store "configmaps" (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "one")) "alpha")
    (let ((collection (crd-api-url "/apis/apiregistration.k8s.io/v1/apiservices"))
          (revision (gethash "resourceVersion" (gethash "metadata" (crd-api-request 200 "/apis/apiregistration.k8s.io/v1/apiservices")))))
      (sb-sys:with-deadline (:seconds 15)
        (multiple-value-bind (stream code)
            (drakma:http-request collection :want-stream t
                                 :parameters `(("watch" . "true") ("resourceVersion" . ,revision) ("timeoutSeconds" . "5")
                                               ("allowWatchBookmarks" . "true")))
          (unwind-protect
               (progn
                 (is (= 200 code))
                 (crd-api-request 201 "/apis/apiextensions.k8s.io/v1/customresourcedefinitions" :method :post :object (crd-fixture))
                 (let ((event (read-template-watch-event stream)))
                   (is (equal "ADDED" (gethash "type" event)))
                   (is (equal (gethash "group" (gethash "spec" (crd-fixture)))
                              (gethash "group" (gethash "spec" (gethash "object" event)))))))
            (close stream)))
        ;; That revision is now behind a change nothing recorded, so it must relist.
        (multiple-value-bind (stream code)
            (drakma:http-request collection :want-stream t :parameters `(("watch" . "true") ("resourceVersion" . ,revision) ("timeoutSeconds" . "1")))
          (unwind-protect
               (let ((event (read-template-watch-event stream)))
                 (is (= 200 code))
                 (is (equal "ERROR" (gethash "type" event)))
                 (is (= 410 (gethash "code" (gethash "object" event)))))
            (close stream))))
      (dolist (event (let ((*watch-test-server* (crd-api-url "")))
                       (apply #'collect-watch-stream "/apis/apiregistration.k8s.io/v1/apiservices" (watch-list-parameters))))
        (is (member (gethash "type" event) '("ADDED" "BOOKMARK") :test #'equal))))))

(test rbac-objects-accept-the-colons-upstream-names-use
  (with-core-api (store directory)
    (values store directory)
    (loop with prefix = "/apis/rbac.authorization.k8s.io/v1/"
          for (collection kind) in '(("clusterroles" "ClusterRole") ("clusterrolebindings" "ClusterRoleBinding")
                                     ("namespaces/alpha/roles" "Role") ("namespaces/alpha/rolebindings" "RoleBinding"))
          for name = "wardler:aggregator-1:auth-delegator"
          for object = (gr8s.resources::core-object "apiVersion" "rbac.authorization.k8s.io/v1" "kind" kind
                                          "metadata" (gr8s.resources::core-object "name" name))
          do (if (search "binding" collection)
                 (setf (gethash "roleRef" object)
                       (gr8s.resources::core-object "apiGroup" "rbac.authorization.k8s.io" "kind" "ClusterRole" "name" "system:auth-delegator")
                       (gethash "subjects" object) #())
                 (setf (gethash "rules" object) #()))
             (check-core-status 201 (concatenate 'string prefix collection) :method :post :object object)
             (is (equal name (gethash "name" (gethash "metadata" (check-core-status 200 (format nil "~A~A/~A" prefix collection name))))))
             (check-core-status 200 (format nil "~A~A/~A" prefix collection name) :method :delete))
    ;; Other kinds keep DNS names.
    (check-core-status 422 "/api/v1/namespaces/alpha/configmaps" :method :post
      :object (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "not:dns")))))

(test pods-can-be-bound-once-to-a-node-that-exists
  (with-core-api (store directory)
    (values directory)
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "bind-id" :name "bind-node" :pod-cidr "10.88.40.0/24"))
    (let* ((pod (create-pod store (parse-pod *valid-pod-json*)))
           (name (pod-name pod))
           (binding (concatenate 'string "/api/v1/namespaces/default/pods/" name "/binding")))
      (flet ((bind (code node &optional (bound-name name))
               (check-core-status
                code binding :method :post
                :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Binding"
                                           "metadata" (gr8s.resources::core-object "name" bound-name)
                                           "target" (gr8s.resources::core-object "kind" "Node" "name" node)))))
        (bind 404 "no-such-node")
        (bind 400 "bind-node" "another-pod")
        (is (null (gr8s.model::pod-node-name (gr8s.store::get-pod store "default" name))))
        (is (= 201 (gethash "code" (bind 201 "bind-node"))))
        (is (equal "bind-node" (gr8s.model::pod-node-name (gr8s.store::get-pod store "default" name))))
        ;; A Pod is bound once.
        (bind 409 "bind-node")))))

(test componentstatuses-are-listed-and-read-only
  (with-core-api (store directory)
    (values store directory)
    (let ((items (gethash "items" (check-core-status 200 "/api/v1/componentstatuses"))))
      (is (equal '("controller-manager" "etcd-0" "scheduler")
                 (map 'list (lambda (item) (gethash "name" (gethash "metadata" item))) items)))
      (is (equal "True" (gethash "status" (aref (gethash "conditions" (aref items 0)) 0)))))
    (is (equal "ComponentStatus" (gethash "kind" (check-core-status 200 "/api/v1/componentstatuses/scheduler"))))
    (check-core-status 404 "/api/v1/componentstatuses/nothing")
    (check-core-status 405 "/api/v1/componentstatuses/scheduler" :method :delete)
    (let ((names (map 'list (lambda (entry) (gethash "name" entry))
                      (gethash "resources" (check-core-status 200 "/api/v1")))))
      (is (member "componentstatuses" names :test #'equal))
      (is (member "pods/binding" names :test #'equal)))))

(test a-chunked-request-body-ends-at-its-last-chunk
  ;; kubectl create --raw -f - chunks what it reads from stdin. The body's read used to
  ;; wait out the connection's 20 second timeout and fail with a 500.
  (with-core-api (store directory)
    (values store directory)
    (let* ((body "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"chunked\"}}")
           (socket (usocket:socket-connect "127.0.0.1" *core-api-port* :element-type '(unsigned-byte 8)))
           (stream (usocket:socket-stream socket)))
      (unwind-protect
           (progn
             (write-sequence
              (trivial-utf-8:string-to-utf-8-bytes
               (format nil "POST /api/v1/namespaces HTTP/1.1~C~CHost: x~C~CContent-Type: application/json~C~CTransfer-Encoding: chunked~C~C~C~C~X~C~C~A~C~C0~C~C~C~C"
                       #\Return #\Linefeed #\Return #\Linefeed #\Return #\Linefeed #\Return #\Linefeed #\Return #\Linefeed
                       (length body) #\Return #\Linefeed body #\Return #\Linefeed
                       #\Return #\Linefeed #\Return #\Linefeed))
              stream)
             (finish-output stream)
             (is-true (usocket:wait-for-input socket :timeout 5 :ready-only t) "no answer within 5 seconds")
             (let ((status (gr8s.apiserver::admission-read-line stream)))
               (is (search " 201 " status) "got ~A" status))
             (is (equal "chunked" (gethash "name" (gethash "metadata" (gr8s.resources::get-core-resource store "namespaces" nil "chunked"))))))
        (usocket:socket-close socket)))))

(test componentstatuses-print-their-health-as-a-table
  (with-core-api (store directory)
    (values store directory)
    (multiple-value-bind (body status)
        (drakma:http-request (core-api-url "/api/v1/componentstatuses")
                             :accept "application/json;as=Table;v=v1;g=meta.k8s.io")
      (is (= 200 status))
      (let* ((table (com.inuoe.jzon:parse (if (stringp body) body (trivial-utf-8:utf-8-bytes-to-string body))))
             (columns (map 'list (lambda (column) (gethash "name" column)) (gethash "columnDefinitions" table)))
             (row (gethash "cells" (aref (gethash "rows" table) 0))))
        (is (equal "Table" (gethash "kind" table)))
        (is (equal '("Name" "Status" "Message" "Error") columns))
        (is (equalp #("controller-manager" "Healthy" "ok" "") row))))))

(test namespaces-carry-their-name-as-a-label
  (with-core-api (store path)
    (values store path)
    (let ((created (check-core-status 201 "/api/v1/namespaces" :method :post
                     :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Namespace"
                                                "metadata" (gr8s.resources::core-object "name" "labelled"
                                                                              "labels" (gr8s.resources::core-object "team" "a"))))))
      (is (equal "labelled" (gethash "kubernetes.io/metadata.name" (gethash "labels" (gethash "metadata" created)))))
      (is (equal "a" (gethash "team" (gethash "labels" (gethash "metadata" created))))))
    ;; An update cannot remove or change it.
    (let ((updated (check-core-status 200 "/api/v1/namespaces/labelled" :method :put
                     :object (gr8s.resources::core-object "apiVersion" "v1" "kind" "Namespace"
                                                "metadata" (gr8s.resources::core-object "name" "labelled"
                                                                              "labels" (gr8s.resources::core-object "kubernetes.io/metadata.name" "other"))))))
      (is (equal "labelled" (gethash "kubernetes.io/metadata.name" (gethash "labels" (gethash "metadata" updated))))))))

(test bound-token-claims-and-self-reviews-reach-every-version
  ;; Admission's userInfo carries a bound token's node and pod claims, which policies match on.
  (let* ((extra (gr8s.resources::core-object "authentication.kubernetes.io/node-name" #("gr8s-local")))
         (actor (gr8s.resources::api-identity-actor
                 (gr8s.resources::make-api-service-account-identity :namespace "ns" :name "default" :uid "u" :extra extra))))
    (is (equal "system:serviceaccount:ns:default" (gethash "username" actor)))
    (is (equalp #("gr8s-local") (gethash "authentication.kubernetes.io/node-name" (gethash "extra" actor)))))
  ;; system:basic-user grants self reviews by group and resource, whatever the version.
  (dolist (path '("/apis/authentication.k8s.io/v1/selfsubjectreviews"
                  "/apis/authentication.k8s.io/v1alpha1/selfsubjectreviews"
                  "/apis/authorization.k8s.io/v1/selfsubjectaccessreviews"
                  "/apis/authorization.k8s.io/v1beta1/selfsubjectrulesreviews"))
    (is (gr8s.apiserver::authenticated-self-review-request-p path :post) "~A" path))
  (dolist (path '("/apis/authentication.k8s.io/v1/tokenreviews"
                  "/apis/authorization.k8s.io/v1/subjectaccessreviews"
                  "/apis/authentication.k8s.io/v1/selfsubjectreviews/x"))
    (is (not (gr8s.apiserver::authenticated-self-review-request-p path :post)) "~A" path))
  (is (not (gr8s.apiserver::authenticated-self-review-request-p "/apis/authentication.k8s.io/v1/selfsubjectreviews" :get))))

;; KEP-127 and KEP-3857: a Node shows what each of its runtime's handlers implements, and
;; whether the runtime implements supplementalGroupsPolicy, as its agent reports them.
(test nodes-report-their-runtime-handlers-features
  (with-temporary-store (store path)
    (values path)
    (gr8s.controllers::register-node store (gr8s.model::make-node-record :id "n1-id" :name "n1" :pod-cidr "10.88.1.0/24"))
    (flet ((status () (gethash "status" (gr8s.resources::node-api-object (gr8s.controllers::get-node store "n1")))))
      ;; Before any report: no handlers, and the bundled containerd's supplementalGroupsPolicy.
      (is (null (gethash "runtimeHandlers" (status))))
      (is (eq t (gethash "supplementalGroupsPolicy" (gethash "features" (status)))))
      (gr8s.controllers::note-node-runtime-handlers store "n1" '(("runc" t t) ("" t nil)) nil)
      (let ((handlers (gethash "runtimeHandlers" (status))))
        (is (equal '("" "runc") (map 'list (lambda (handler) (gethash "name" handler)) handlers)))
        (is (eq t (gethash "recursiveReadOnlyMounts" (gethash "features" (aref handlers 0)))))
        (is (null (gethash "userNamespaces" (gethash "features" (aref handlers 0)))))
        (is (eq t (gethash "userNamespaces" (gethash "features" (aref handlers 1))))))
      (is (null (gethash "supplementalGroupsPolicy" (gethash "features" (status)))))
      (is (search "\"userNamespaces\":false" (com.inuoe.jzon:stringify (status))))
      ;; An unchanged report publishes nothing new.
      (let ((version (gr8s.model::node-record-resource-version (gr8s.controllers::get-node store "n1"))))
        (gr8s.controllers::note-node-runtime-handlers store "n1" '(("" t nil) ("runc" t t)) nil)
        (is (equal version (gr8s.model::node-record-resource-version (gr8s.controllers::get-node store "n1"))))))))
