;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; gr8s's Cluster API bootstrap provider resources (work item C9).

(in-package #:gr8s/tests)

(in-suite gr8s)

(defparameter +gr8sconfigs-path+ "/apis/bootstrap.cluster.x-k8s.io/v1alpha1/namespaces/default/gr8sconfigs")

(test cluster-api-bootstrap-resources-follow-the-v1beta2-contract
  (with-core-api (store directory)
    (values directory)
    (is (= 404 (nth-value 1 (core-api-request
                             "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/gr8sconfigs.bootstrap.cluster.x-k8s.io")))
        "nothing is served without --cluster-api-bootstrap")
    (gr8s.controllers::ensure-cluster-api-bootstrap-resources store)
    (gr8s.controllers::ensure-cluster-api-bootstrap-resources store)
    (dolist (name '("gr8sconfigs.bootstrap.cluster.x-k8s.io" "gr8sconfigtemplates.bootstrap.cluster.x-k8s.io"))
      (let* ((crd (check-core-status 200 (format nil "/apis/apiextensions.k8s.io/v1/customresourcedefinitions/~A" name)))
             (spec (gethash "spec" crd)))
        (is (equal "v1alpha1" (gethash "cluster.x-k8s.io/v1beta2" (gethash "labels" (gethash "metadata" crd))))
            "~A maps the v1beta2 contract to the version it serves" name)
        (is (equal "Namespaced" (gethash "scope" spec)))
        (is (equalp #("cluster-api") (gethash "categories" (gethash "names" spec))))
        (is (hash-table-p (gethash "status" (gethash "subresources" (aref (gethash "versions" spec) 0)))))))
    (is (poll-until (lambda () (eql 200 (nth-value 1 (core-api-request +gr8sconfigs-path+)))) :timeout 10)
        "GR8sConfigs are served once their CRD is established")
    (check-core-status 201 +gr8sconfigs-path+ :method :post
      :object (gr8s.resources::core-object
               "apiVersion" "bootstrap.cluster.x-k8s.io/v1alpha1" "kind" "GR8sConfig"
               "metadata" (gr8s.resources::core-object "name" "worker-0")
               "spec" (gr8s.resources::core-object)))
    ;; What the bootstrap controller (C11) will write, through the status subresource.
    (check-core-status 200 (format nil "~A/worker-0/status" +gr8sconfigs-path+) :method :patch
      :content-type "application/merge-patch+json"
      :object (gr8s.resources::core-object
               "status" (gr8s.resources::core-object
                         "dataSecretName" "worker-0"
                         "initialization" (gr8s.resources::core-object "dataSecretCreated" t))))
    (let ((status (gethash "status" (check-core-status 200 (format nil "~A/worker-0" +gr8sconfigs-path+)))))
      (is (equal "worker-0" (gethash "dataSecretName" status)))
      (is (eq t (gethash "dataSecretCreated" (gethash "initialization" status)))))
    (check-core-status 201 "/apis/bootstrap.cluster.x-k8s.io/v1alpha1/namespaces/default/gr8sconfigtemplates"
      :method :post
      :object (gr8s.resources::core-object
               "apiVersion" "bootstrap.cluster.x-k8s.io/v1alpha1" "kind" "GR8sConfigTemplate"
               "metadata" (gr8s.resources::core-object "name" "workers")
               "spec" (gr8s.resources::core-object
                       "template" (gr8s.resources::core-object "spec" (gr8s.resources::core-object)))))
    (let ((role (check-core-status 200 "/apis/rbac.authorization.k8s.io/v1/clusterroles/gr8s:cluster-api-bootstrap")))
      (is (equal "true" (gethash "cluster.x-k8s.io/aggregate-to-manager"
                                 (gethash "labels" (gethash "metadata" role))))))))

(test cluster-api-bootstrap-is-a-serve-flag
  (is (eq t (getf (parse-cli-options '("serve" "--cluster-api-bootstrap")) :cluster-api-bootstrap)))
  (is (null (getf (parse-cli-options '("serve")) :cluster-api-bootstrap))))
