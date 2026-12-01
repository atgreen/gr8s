;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Build what fences a gr8 run from its Gr8Run (multigr8-1uy.2), as gr8's client
;;;; builds it today (internal/client allow.go and runpolicy.go): a
;;;; ClusterNetworkPolicy letting the run's Pod reach its policy's hosts, and a
;;;; SandboxProfile carrying its egress block. Both are cluster-scoped, so neither can
;;;; be owned by the namespaced Gr8Run: each is named and annotated for it, and goes
;;;; when it does. They are for the Pod the Gr8Run names in its own namespace alone,
;;;; so a Gr8Run widens nothing its namespace's other Pods may do. What the policy
;;;; asks of the sandbox itself (home, env, hide, refuse) is gr8's to apply inside
;;;; the Pod, reading the Gr8Run.

(in-package #:gr8s.server)

(defparameter +gr8run-annotation+ "gr8s.io/gr8run"
  "On what gr8s builds for a Gr8Run: NAMESPACE/NAME of the Gr8Run it is for.")

(defun gr8run-object-name (namespace name)
  "The name of what gr8s builds for Gr8Run NAME in NAMESPACE: unique across
namespaces, and never one gr8's client or a run namespace uses."
  (format nil "gr8run.~A.~A" namespace name))

(defun gr8run-built-metadata (namespace name pod)
  (core-object "name" (gr8run-object-name namespace name)
               "labels" (core-object "app.kubernetes.io/managed-by" "gr8" +gr8-run-label+ pod)
               "annotations" (core-object +gr8run-annotation+ (format nil "~A/~A" namespace name))))

(defun gr8run-objects (gr8run)
  "What GR8RUN's policy asks gr8s to build, as (resource object) pairs."
  (let* ((metadata (gethash "metadata" gr8run))
         (namespace (gethash "namespace" metadata))
         (name (gethash "name" metadata))
         (spec (gethash "spec" gr8run))
         (pod (gethash "pod" spec))
         (policy (gethash "policy" spec (core-object)))
         (hosts (gethash "hosts" policy #()))
         (egress (gethash "egress" policy))
         (in-namespace (core-object "matchLabels" (core-object "kubernetes.io/metadata.name" namespace)))
         (objects '()))
    (when (plusp (length hosts))
      (push (list "clusternetworkpolicies"
                  (core-object
                   "apiVersion" "policy.networking.k8s.io/v1alpha2" "kind" "ClusterNetworkPolicy"
                   "metadata" (gr8run-built-metadata namespace name pod)
                   "spec" (core-object
                           "tier" "Admin" "priority" 10
                           "subject" (core-object "pods" (core-object
                                                          "namespaceSelector" in-namespace
                                                          "podSelector" (core-object "matchLabels"
                                                                                     (core-object +gr8-run-label+ pod))))
                           "egress" (vector (core-object "name" "gr8-allow" "action" "Accept"
                                                         "to" (vector (core-object "domainNames"
                                                                                   (gr8s.resources::copy-core-object hosts))))))))
            objects))
    (when egress
      (push (list "sandboxprofiles"
                  (core-object
                   "apiVersion" "gr8.gr8s.io/v1alpha1" "kind" "SandboxProfile"
                   "metadata" (gr8run-built-metadata namespace name pod)
                   "spec" (core-object "commands" (vector (gethash "command" spec)) "run" pod
                                       "egress" (gr8s.resources::copy-core-object egress)
                                       "namespaceSelector" (gr8s.resources::copy-core-object in-namespace))))
            objects))
    (nreverse objects)))

(defun gr8run-record-status (store gr8run built)
  "Record on GR8RUN what was BUILT, (resource object) pairs, when that changed."
  (let* ((metadata (gethash "metadata" gr8run))
         (status (core-object
                  "observedGeneration" (gethash "generation" metadata 1)
                  "built" (coerce (loop for (nil object) in built
                                        collect (core-object "kind" (gethash "kind" object)
                                                             "name" (gethash "name" (gethash "metadata" object))))
                                  'vector))))
    (unless (equal (com.inuoe.jzon:stringify status)
                   (com.inuoe.jzon:stringify (gethash "status" gr8run (core-object))))
      (let ((gr8s.resources::*typed-api-status-write* t))
        (ignore-errors
         (gr8s.resources::update-core-resource
          store "gr8runs" (gethash "namespace" metadata) (gethash "name" metadata)
          (lambda (current)
            (setf (gethash "status" current) status)
            current)))))))

(defun reconcile-gr8runs (store)
  "Build what each Gr8Run's policy asks for, and take away what was built for one
that is gone or no longer asks for it."
  (let ((wanted (make-hash-table :test #'equal)))
    (dolist (gr8run (gr8s.resources::list-core-resources store "gr8runs"))
      (unless (gethash "deletionTimestamp" (gethash "metadata" gr8run))
        (let ((built (gr8run-objects gr8run)))
          (loop for (resource object) in built
                do (setf (gethash (list resource (gethash "name" (gethash "metadata" object))) wanted) t)
                   (gr8-apply-object store resource nil object))
          (gr8run-record-status store gr8run built))))
    (dolist (resource '("clusternetworkpolicies" "sandboxprofiles"))
      (dolist (object (gr8s.resources::list-core-resources store resource))
        (let ((metadata (gethash "metadata" object)))
          (when (and (gethash +gr8run-annotation+ (gethash "annotations" metadata (core-object)))
                     (not (gethash (list resource (gethash "name" metadata)) wanted)))
            (ignore-errors
             (gr8s.resources::delete-core-resource store resource nil (gethash "name" metadata)))))))))
