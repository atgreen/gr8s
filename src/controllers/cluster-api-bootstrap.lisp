;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; gr8s as a Cluster API bootstrap provider: its resources.
;;;;
;;;; Cluster API's infrastructure providers create cloud machines; a bootstrap
;;;; provider gives each the data it boots with. gr8s's is built into `gr8s serve'
;;;; (docs/design-cloud-node-provisioning.md) and, with `serve --cluster-api-bootstrap',
;;;; registers what the v1beta2 contract requires (cluster-api
;;;; docs/book/src/developer/providers/contracts/bootstrap-config.md): namespaced
;;;; GR8sConfig and GR8sConfigTemplate CRDs in bootstrap.cluster.x-k8s.io, named as
;;;; contract.CalculateCRDName names them, labelled with the contract version each
;;;; CRD version serves, in the cluster-api category, with a status subresource;
;;;; and a ClusterRole aggregated into Cluster API's manager role, which creates
;;;; GR8sConfigs from templates. The controller that fills in a GR8sConfig's data
;;;; Secret and status is work item C11. Work item C9.

(in-package #:gr8s.controllers)

(defparameter +cluster-api-bootstrap-group+ "bootstrap.cluster.x-k8s.io")
(defparameter +cluster-api-bootstrap-version+ "v1alpha1"
  "The one version gr8s serves its bootstrap resources at.")
(defparameter +cluster-api-contract-label+ "cluster.x-k8s.io/v1beta2"
  "Maps the Cluster API contract version gr8s implements to the CRD versions that
   serve it (underscore-separated).")

(defun cluster-api-bootstrap-crd (kind)
  "The CustomResourceDefinition of KIND (GR8sConfig or GR8sConfigTemplate)."
  (let* ((plural (format nil "~(~A~)s" kind))
         (status (core-object "type" "object" "x-kubernetes-preserve-unknown-fields" t)))
    (core-object
     "apiVersion" "apiextensions.k8s.io/v1" "kind" "CustomResourceDefinition"
     "metadata" (core-object
                 "name" (format nil "~A.~A" plural +cluster-api-bootstrap-group+)
                 "labels" (core-object +cluster-api-contract-label+ +cluster-api-bootstrap-version+
                                       "app.kubernetes.io/managed-by" "gr8s"))
     "spec" (core-object
             "group" +cluster-api-bootstrap-group+ "scope" "Namespaced"
             "names" (core-object "kind" kind "listKind" (format nil "~AList" kind)
                                  "plural" plural "singular" (format nil "~(~A~)" kind)
                                  "categories" (vector "cluster-api"))
             "versions"
             (vector
              (core-object
               "name" +cluster-api-bootstrap-version+ "served" t "storage" t
               "subresources" (core-object "status" (core-object))
               "schema" (core-object
                         "openAPIV3Schema"
                         (core-object
                          "type" "object"
                          "properties" (core-object
                                        "spec" (core-object "type" "object"
                                                            "x-kubernetes-preserve-unknown-fields" t)
                                        "status" status)))))))))

(defun cluster-api-bootstrap-cluster-role ()
  "Read/write on gr8s's bootstrap resources for Cluster API's manager, through the
   aggregation label its ClusterRole selects, as the contract asks of a provider."
  (core-object
   "metadata" (core-object "name" "gr8s:cluster-api-bootstrap"
                           "labels" (core-object "cluster.x-k8s.io/aggregate-to-manager" "true"
                                                 "app.kubernetes.io/managed-by" "gr8s"))
   "rules" (vector
            (core-object "apiGroups" (vector +cluster-api-bootstrap-group+)
                         "resources" (vector "gr8sconfigs" "gr8sconfigs/status"
                                             "gr8sconfigtemplates")
                         "verbs" (vector "create" "delete" "get" "list" "patch" "update" "watch")))))

(defun ensure-cluster-api-bootstrap-resources (store)
  "Create gr8s's bootstrap CRDs and Cluster API's ClusterRole for them, keeping any
   that exist. Idempotent; a concurrent creator's object wins."
  (flet ((ensure (resource object)
           (handler-case (gr8s.resources::create-core-resource store resource object nil)
             (kubernetes-error (condition)
               (unless (= 409 (kubernetes-error-status-code condition))
                 (error condition))))))
    (ensure "customresourcedefinitions" (cluster-api-bootstrap-crd "GR8sConfig"))
    (ensure "customresourcedefinitions" (cluster-api-bootstrap-crd "GR8sConfigTemplate"))
    (ensure "clusterroles" (cluster-api-bootstrap-cluster-role))))
