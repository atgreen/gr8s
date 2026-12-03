;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Worker join tokens every HA member accepts, and accepts only once.
;;;;
;;;; `gr8s join-token' writes a token record into the PKI directory of the member
;;;; it runs on, and a single server checks and spends tokens there. In HA an agent
;;;; may enroll through any member, so each member publishes the unused worker
;;;; tokens in its own directory as private core resources, one per token, and
;;;; marks its files "published" so they are never spent locally. HA enrollment
;;;; reads and spends only the replicated record. Spending is a core write whose
;;;; delta carries the record it expected (docs/ha-core-transactions.md), so when
;;;; two members spend one token at once, Raft applies one and rejects the other
;;;; as a conflict. A record only ever leaves "unused", so the same-content-again
;;;; gap that document notes can't arise. Raft member tokens are unaffected: they
;;;; live in the Raft PKI and are only spent by the member that issued them.
;;;; Work item C2b in docs/design-cloud-node-provisioning.md.

(in-package #:gr8s.resources)

(defparameter +join-token-resource+ "nodejointokens")

;; Persisted and replicated with the core resources, never served by generic CRUD.
(pushnew '("nodejointokens" "NodeJoinToken" "gr8s.io/v1" nil)
         *internal-stored-resource-types* :test #'equal)

(defun replicated-join-token-key (identifier)
  (core-resource-key +join-token-resource+ nil identifier))

(defun replicated-join-token (store identifier)
  "The replicated record (a table with the token-file fields) of the token named
   IDENTIFIER, or NIL."
  (let ((object (gethash (replicated-join-token-key identifier) (pod-store-resources store))))
    (and object (gethash "spec" object))))

(defun copy-join-token-record (record)
  (let ((copy (make-hash-table :test #'equal)))
    (maphash (lambda (key value) (setf (gethash key copy) value)) record)
    copy))

(defun write-replicated-join-token (store identifier record)
  "Commit RECORD as the token IDENTIFIER's replicated state, conditional on what
   this member last saw of it. Caller holds the store lock (WITH-CORE-WRITE)."
  (let* ((key (replicated-join-token-key identifier))
         (resources (copy-core-resource-index store))
         (old (gethash key resources))
         (revision (1+ (pod-store-resource-revision store)))
         (object (core-object
                  "apiVersion" "gr8s.io/v1" "kind" "NodeJoinToken"
                  "metadata" (core-object "name" identifier)
                  "spec" record)))
    (prepare-core-resource-metadata object old revision)
    (setf (gethash key resources) object)
    (commit-core-resources store resources revision)))

(defun publish-local-join-tokens (store pki)
  "Publish every unused, unexpired worker token in PKI's directory that the
   cluster doesn't hold yet, then mark its file \"published\". Returns how many
   this call published. A token already published (by a concurrent or earlier
   pass on this member, whose file update was lost) only has its file marked.
   Takes no PKI lock: it would be held across a Raft write."
  (let ((published 0))
    (dolist (entry (gr8s.security::local-unused-join-tokens pki :role "node") published)
      (destructuring-bind (identifier record path) entry
        (unless (replicated-join-token store identifier)
          (handler-case
              (progn
                (with-core-write (store)
                  (unless (replicated-join-token store identifier)
                    (write-replicated-join-token store identifier (copy-join-token-record record))))
                (incf published))
            ;; Another pass on this member created it first; ours expected none.
            (kubernetes-error (condition)
              (unless (eql 409 (kubernetes-error-status-code condition))
                (error condition)))))
        (when (replicated-join-token store identifier)
          (gr8s.security::write-token-record-state path record "published"))))))

(defun spend-replicated-join-token (store token node-name)
  "Check TOKEN against its replicated record for NODE-NAME and mark it used, once
   across the cluster. Signals a PKI failure when the token is unknown, wrong,
   revoked, expired or already used, including when another member spent it at
   the same moment."
  (multiple-value-bind (identifier secret) (gr8s.security::split-join-token token)
    (handler-case
        (with-core-write (store)
          (let ((record (replicated-join-token store identifier)))
            (unless record
              (gr8s.security::pki-fail "invalid-token" "Unknown join token"))
            (gr8s.security::check-token-record record secret node-name :expected-role :node)
            (let ((spent (copy-join-token-record record)))
              (setf (gethash "state" spent) "used"
                    (gethash "changedAt" spent) (get-universal-time))
              (write-replicated-join-token store identifier spent))))
      (kubernetes-error (condition)
        (if (eql 409 (kubernetes-error-status-code condition))
            (gr8s.security::pki-fail "token-already-used" "Join token has already been used")
            (error condition))))
    t))

(defun revoke-replicated-join-token (store identifier)
  "Refuse the unused replicated token IDENTIFIER from now on, on every member.
   Returns T when it was unused and is now revoked, NIL when it was already used
   or revoked. Signals for an unknown token."
  (with-core-write (store)
    (let ((record (replicated-join-token store identifier)))
      (unless record
        (gr8s.security::pki-fail "invalid-token" "Unknown join token"))
      (when (equal "unused" (gethash "state" record))
        (let ((revoked (copy-join-token-record record)))
          (setf (gethash "state" revoked) "revoked"
                (gethash "changedAt" revoked) (get-universal-time))
          (write-replicated-join-token store identifier revoked))
        t))))

(defun enroll-node-with-replicated-token (store pki node-name token ca-fingerprint csr
                                          &key revoked-through)
  "The HA counterpart of ENROLL-NODE-CSR: check the CA pin and the CSR, spend
   TOKEN through consensus, then sign. Publishes this member's own new tokens
   first, so a token made here a moment ago works at once."
  (gr8s.security::ensure-valid-node-name node-name)
  (gr8s.security::check-ca-pin pki ca-fingerprint)
  (gr8s.security::parse-and-verify-node-csr csr node-name)
  (publish-local-join-tokens store pki)
  (spend-replicated-join-token store token node-name)
  (gr8s.security::wait-past-revocation revoked-through)
  (gr8s.security::sign-node-csr pki node-name csr))

(defun prune-replicated-join-tokens (store &key (now (get-universal-time)))
  "Delete the replicated token records that are stale
   (GR8S.SECURITY::JOIN-TOKEN-RECORD-STALE-P), in one write. Returns how many. Any
   member may prune: when two do at once, one write conflicts and changes nothing,
   and is ignored."
  (let ((stale (loop for key being the hash-keys of (pod-store-resources store)
                       using (hash-value object)
                     when (and (equal "NodeJoinToken" (gethash "kind" object))
                               (gr8s.security::join-token-record-stale-p
                                (gethash "spec" object) now))
                       collect key)))
    (when stale
      (handler-case
          (with-core-write (store)
            (let ((resources (copy-core-resource-index store))
                  (removed 0))
              (dolist (key stale)
                (when (remhash key resources) (incf removed)))
              (when (plusp removed)
                (commit-core-resources store resources (1+ (pod-store-resource-revision store))))
              removed))
        (kubernetes-error (condition)
          (if (eql 409 (kubernetes-error-status-code condition))
              0
              (error condition)))))))

(defun extend-replicated-join-token (store identifier expires-at)
  "The replicated counterpart of GR8S.SECURITY::EXTEND-JOIN-TOKEN: move the unused
   token IDENTIFIER's expiry to EXPIRES-AT, never earlier, on every member. Returns
   T when it changed. Signals for an unknown token."
  (with-core-write (store)
    (let ((record (replicated-join-token store identifier)))
      (unless record
        (gr8s.security::pki-fail "invalid-token" "Unknown join token"))
      (let ((current (gethash "expiresAt" record)))
        (when (and (equal "unused" (gethash "state" record))
                   (integerp current) (< current expires-at))
          (let ((extended (copy-join-token-record record)))
            (setf (gethash "expiresAt" extended) expires-at)
            (write-replicated-join-token store identifier extended))
          t)))))
