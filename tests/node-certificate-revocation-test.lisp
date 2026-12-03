;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Revoking a node's certificates by name and time (work item C1).

(in-package #:gr8s/tests)

(in-suite gr8s)

(defun enroll-test-node (pki path node-name &key revoked-through)
  "Enroll NODE-NAME with a fresh token and key under PATH; return its certificate PEM."
  (let ((csr (gr8s.security::generate-node-key-and-csr
              node-name (merge-pathnames (format nil "~A-~36R.key" node-name (random (expt 36 8))) path))))
    (gr8s.security::enroll-node-csr
     pki node-name (gr8s.security::create-join-token pki node-name)
     (gr8s.security::cluster-pki-ca-fingerprint pki) csr
     :revoked-through revoked-through)))

(defun test-certificate-issued-at (pem)
  (gr8s.security::certificate-issued-at (gr8s.security::certificate-from-pem pem)))

(test node-certificates-issued-at-or-before-revocation-are-refused
  (with-temporary-pki (pki path)
    (let* ((old (enroll-test-node pki path "worker-a"))
           (issued (test-certificate-issued-at old)))
      (is (<= (abs (- issued (get-universal-time))) 2)
          "issued-at recovers the signing time from the back-dated notBefore")
      (is-true (gr8s.security::verify-node-certificate pki old "worker-a" :revoked-through nil))
      (is-true (gr8s.security::verify-node-certificate pki old "worker-a" :revoked-through (1- issued))
               "a revocation before the certificate was issued does not touch it")
      (is (string= "certificate-revoked"
                   (pki-error-reason-from
                    (lambda ()
                      (gr8s.security::verify-node-certificate
                       pki old "worker-a" :revoked-through issued))))
          "a certificate issued in the second of the revocation is refused")
      (is (string= "certificate-revoked"
                   (pki-error-reason-from
                    (lambda ()
                      (gr8s.security::verify-node-certificate
                       pki old "worker-a" :revoked-through (+ issued 60)))))))))

(test enrollment-after-revocation-issues-a-certificate-that-is-accepted
  (with-temporary-pki (pki path)
    ;; Revoked in this very second: enrollment must wait it out, or it would spend
    ;; the one-time token on a certificate the revocation already refuses.
    (let* ((revoked-through (get-universal-time))
           (fresh (enroll-test-node pki path "worker-a" :revoked-through revoked-through)))
      (is (> (test-certificate-issued-at fresh) revoked-through))
      (is-true (gr8s.security::verify-node-certificate
                pki fresh "worker-a" :revoked-through revoked-through)))))

(test renewal-refuses-a-revoked-certificate
  (with-temporary-pki (pki path)
    (let* ((old (enroll-test-node pki path "worker-a"))
           (certificate (gr8s.security::certificate-from-pem old))
           (csr (gr8s.security::generate-node-key-and-csr
                 "worker-a" (merge-pathnames "worker-a-renew.key" path))))
      (is (string= "certificate-revoked"
                   (pki-error-reason-from
                    (lambda ()
                      (gr8s.security::renew-authenticated-node-csr
                       pki "worker-a" certificate csr
                       :revoked-through (gr8s.security::certificate-issued-at certificate))))))
      (is (stringp (gr8s.security::renew-authenticated-node-csr pki "worker-a" certificate csr))
          "an unrevoked certificate still renews"))))

(test node-certificate-revocations-are-durable-monotonic-and-per-node
  (with-temporary-store (store path)
    (is (null (gr8s.resources::node-certificate-revoked-through store "worker-a")))
    (is (= 1000 (gr8s.resources::revoke-node-certificates store "worker-a" :now 1000)))
    (is (= 1000 (gr8s.resources::revoke-node-certificates store "worker-a" :now 900))
        "a later revocation never moves the time back")
    (is (= 2000 (gr8s.resources::revoke-node-certificates store "worker-b" :now 2000)))
    (is (= 1000 (gr8s.resources::node-certificate-revoked-through store "worker-a")))
    (let ((reopened (open-store path)))
      (is (= 1000 (gr8s.resources::node-certificate-revoked-through reopened "worker-a"))
          "the revocation survives a restart")
      (is (= 2000 (gr8s.resources::node-certificate-revoked-through reopened "worker-b"))))))

(test node-certificate-revocations-replicate-through-raft
  (with-temporary-store (s1 p1)
    (with-temporary-store (s2 p2)
      (declare (ignore p1 p2))
      (let ((h1 nil) (h2 nil))
        (unwind-protect
             (progn
               (setf h1 (gr8s.ha::start-ha-control-plane s1 :id "cp1" :init t))
               (is (poll-until (lambda () (gr8s.ha::ha-control-plane-leader-p h1))))
               (let ((leader-port (gr8s.raft.transport::raft-member-port
                                   (gr8s.ha::ha-control-plane-member h1))))
                 (setf h2 (gr8s.ha::start-ha-control-plane
                           s2 :id "cp2" :join-host "127.0.0.1" :join-port leader-port)))
               (is (poll-until
                    (lambda () (member "cp2" (cl-raft::raft-node-peers
                                              (gr8s.raft.transport::raft-member-node
                                               (gr8s.ha::ha-control-plane-member h1)))
                                       :test #'equal))))
               ;; Revoked on the follower: forwarded to the leader, applied everywhere.
               (gr8s.resources::revoke-node-certificates s2 "worker-a" :now 1234)
               (is (eql 1234 (gr8s.resources::node-certificate-revoked-through s2 "worker-a"))
                   "the revoking member reads its own write")
               (is (poll-until
                    (lambda () (eql 1234 (gr8s.resources::node-certificate-revoked-through s1 "worker-a")))
                    :timeout 10)
                   "the revocation reaches the leader"))
          (when h2 (gr8s.ha::stop-ha-control-plane h2))
          (when h1 (gr8s.ha::stop-ha-control-plane h1)))))))

(test revoked-node-client-certificates-do-not-authenticate-to-the-api
  (with-temporary-pki (pki pki-path)
    (with-temporary-store (store path)
      (declare (ignore path))
      (let* ((pem (enroll-test-node pki pki-path "worker-a"))
             (chain (list (gr8s.security::certificate-from-pem pem)))
             (issued (test-certificate-issued-at pem))
             (node (gr8s.resources::make-api-user-identity
                    :username "system:node:worker-a" :groups '("system:nodes")))
             (user (gr8s.resources::make-api-user-identity
                    :username "worker-a" :groups '("developers"))))
        (is (not (gr8s.apiserver::revoked-node-certificate-identity-p store node chain))
            "an unrevoked node authenticates")
        (gr8s.resources::revoke-node-certificates store "worker-a" :now issued)
        (is-true (gr8s.apiserver::revoked-node-certificate-identity-p store node chain))
        (is (not (gr8s.apiserver::revoked-node-certificate-identity-p store user chain))
            "only system:node identities are subject to node revocation")
        (is (not (gr8s.apiserver::revoked-node-certificate-identity-p store nil chain)))))))
