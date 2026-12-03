;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; The replicated record of when each node's certificates were revoked.
;;;;
;;;; A node is revoked by name and time, not by certificate serial: gr8s keeps no
;;;; list of the serials it issues, and one node holds several certificates (its
;;;; session certificate, its renewals, its kubelet client and serving ones).
;;;; Every certificate gr8s issued for the node at or before the recorded time is
;;;; refused; one issued later, after re-enrolling with a new join token, is not.
;;;; The record is a private core resource, so it is written through the ordinary
;;;; core transaction path: replicated through Raft in HA, journaled otherwise, and
;;;; kept after the Node itself is deleted. Work item C1 in
;;;; docs/design-cloud-node-provisioning.md.

(in-package #:gr8s.resources)

(defparameter +node-certificate-revocation-resource+ "nodecertificaterevocations")
(defparameter +node-certificate-revocation-name+ "cluster")

;; Persisted and replicated with the core resources, never served by generic CRUD.
(pushnew '("nodecertificaterevocations" "NodeCertificateRevocations" "gr8s.io/v1" nil)
         *internal-stored-resource-types* :test #'equal)

(defun node-certificate-revocation-key ()
  (core-resource-key +node-certificate-revocation-resource+ nil
                     +node-certificate-revocation-name+))

(defun node-certificate-revocations (store)
  "The current table of node name -> revocation time (universal time), or NIL."
  (let ((state (gethash (node-certificate-revocation-key) (pod-store-resources store))))
    (and state (gethash "nodes" (gethash "spec" state)))))

(defun node-certificate-revoked-through (store node-name)
  "The universal time at or before which NODE-NAME's certificates are refused, or
   NIL when they were never revoked."
  (let* ((nodes (node-certificate-revocations store))
         (time (and nodes (gethash node-name nodes))))
    (and (integerp time) time)))

(defun revoke-node-certificates (store node-name &key (now (get-universal-time)))
  "Refuse, from now on, every certificate issued for NODE-NAME at or before NOW.
   Durable and replicated before it returns. A later revocation only moves the
   time forward. Returns the recorded time."
  (with-core-write (store)
    (let* ((key (node-certificate-revocation-key))
           (resources (copy-core-resource-index store))
           (old (gethash key resources))
           (nodes (let ((copy (make-hash-table :test #'equal))
                        (current (node-certificate-revocations store)))
                    (when current
                      (maphash (lambda (name time) (setf (gethash name copy) time)) current))
                    copy))
           (time (max now (or (gethash node-name nodes) 0)))
           (revision (1+ (pod-store-resource-revision store)))
           (state (core-object
                   "apiVersion" "gr8s.io/v1" "kind" "NodeCertificateRevocations"
                   "metadata" (core-object "name" +node-certificate-revocation-name+)
                   "spec" (core-object "nodes" nodes))))
      (setf (gethash node-name nodes) time)
      (prepare-core-resource-metadata state old revision)
      (setf (gethash key resources) state)
      (commit-core-resources store resources revision)
      time)))
