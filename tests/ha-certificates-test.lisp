;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Verify the certificates a long-lived HA cluster depends on: agents enrolled
;;;; with one control plane work with another after a failover, and member
;;;; certificates renew before they expire, over real TLS on localhost.

(in-package #:gr8s/tests)
(in-suite raft-tls)

(defun enroll-test-worker (pki directory)
  "Return the certificate and key paths of worker node \"worker\" enrolled with PKI."
  (let* ((directory (uiop:ensure-directory-pathname directory))
         (key (merge-pathnames "worker.key" directory))
         (certificate (merge-pathnames "worker.crt" directory)))
    (gr8s.security::write-private-text-exclusively
     certificate
     (gr8s.security::enroll-node-csr pki "worker" (gr8s.security::create-join-token pki "worker")
                            (gr8s.security::cluster-pki-ca-fingerprint pki)
                            (gr8s.security::generate-node-key-and-csr "worker" key)))
    (values certificate key)))

(defun member-certificate-fingerprint (credentials)
  (pure-tls:certificate-fingerprint
   (first (pure-tls:load-certificate-chain (gr8s.security::raft-credentials-certificate-path credentials)))))

(defun presented-certificate-fingerprint (credentials port)
  "Return the fingerprint of the certificate the member at PORT presents to a new connection."
  (let ((channel (gr8s.security::make-raft-channel credentials "127.0.0.1" port 5)))
    (unwind-protect
         (pure-tls:certificate-fingerprint
          (pure-tls:tls-peer-certificate (ag-http2:connection-stream (ag-grpc:channel-connection channel))))
      (ignore-errors (ag-grpc:channel-close channel)))))

(defun control-plane-credentials (control-plane)
  (gr8s.raft.transport::raft-member-credentials (gr8s.ha::ha-control-plane-member control-plane)))

(defun far-future () (+ (get-universal-time) (* 340 24 60 60)))

(defmacro with-joined-witness ((witness founder state) &body body)
  "Run BODY with WITNESS a member of FOUNDER's cluster, its credentials under the directory STATE."
  `(let* ((raft-pki (member-raft-pki ,founder))
          (,witness (gr8s.raft.transport::start-raft-member
                     "w1" :credentials (gr8s.security::ensure-raft-joiner-credentials
                                        (merge-pathnames "raft/" (uiop:ensure-directory-pathname ,state))
                                        "w1" "127.0.0.1" (control-plane-port ,founder)
                                        :role :witness :node-name "w1"
                                        :token (gr8s.security::create-join-token raft-pki "w1" :role :witness)
                                        :ca-pin (gr8s.security::cluster-pki-ca-fingerprint raft-pki)))))
     (unwind-protect
          (progn
            (gr8s.raft.transport::raft-member-start ,witness)
            (is (gr8s.raft.transport::raft-cluster-join ,witness "127.0.0.1" (control-plane-port ,founder)
                                         :role :witness :node-name "w1"))
            (is (poll-until (lambda ()
                              (assoc "w1" (gr8s.raft.transport::raft-cluster-members (gr8s.ha::ha-control-plane-member ,founder))
                                     :test #'equal))
                            :timeout 20))
            ,@body)
       (gr8s.raft.transport::stop-raft-member ,witness))))

(defun request-renewal (credentials port member-id key)
  "Ask the member at PORT, using CREDENTIALS, to renew MEMBER-ID's certificate using its KEY."
  (let ((channel (gr8s.security::make-raft-channel credentials "127.0.0.1" port 10)))
    (unwind-protect
         (gr8s.node.v1::raft-transport-renew-member
          (gr8s.node.v1::make-raft-transport-stub channel)
          (make-instance 'gr8s.node.v1::renew-member-request
                         :certificate-request (gr8s.security::generate-node-key-and-csr member-id key))
          :timeout 10)
      (ignore-errors (ag-grpc:channel-close channel)))))

(test encrypted-pki-authority-transitions-replicate-to-every-voter
  (with-founded-cluster (founder)
    (with-temporary-store (s2 p2)
      (with-temporary-store (s3 p3)
        (let ((h2 nil) (h3 nil)
              (leader-store (gr8s.ha::ha-control-plane-store founder)))
          (unwind-protect
               (progn
                 (gr8s.resources::publish-pki-authority leader-store)
                 (setf h2 (join-control-plane founder s2 p2 "cp2")
                       h3 (join-control-plane founder s3 p3 "cp3"))
                 (is (poll-until
                      (lambda ()
                        (and (gr8s.resources::current-pki-authority-envelope s2)
                             (gr8s.resources::current-pki-authority-envelope s3)))
                      :timeout 15))
                 (gr8s.server::update-replicated-pki-authority leader-store "ca" :prepare)
                 (is (poll-until
                      (lambda ()
                        (every (lambda (root)
                                 (probe-file (merge-pathnames "pki/pki/cluster-ca-next.key" root)))
                               (list (gr8s.store::pod-store-path leader-store) p2 p3)))
                      :timeout 15)
                     "every voter extracts prepared CA material")
                 (gr8s.server::update-replicated-pki-authority leader-store "ca" :promote)
                 (is (poll-until
                      (lambda ()
                        (let ((fingerprints
                                (mapcar
                                 (lambda (root)
                                   (gr8s.security::cluster-pki-ca-fingerprint
                                    (gr8s.security::ensure-cluster-pki
                                     (merge-pathnames "pki/" root))))
                                 (list (gr8s.store::pod-store-path leader-store) p2 p3))))
                          (and (every (lambda (fingerprint)
                                        (equal (first fingerprints) fingerprint))
                                      (rest fingerprints))
                               (every (lambda (root)
                                        (probe-file
                                         (merge-pathnames "pki/pki/cluster-ca-retiring.key" root)))
                                      (list (gr8s.store::pod-store-path leader-store) p2 p3)))))
                      :timeout 15)
                     "promotion installs one active CA and retiring key on every voter")
                 ;; A member that has just joined does not vote yet. Without both
                 ;; votes the survivors cannot elect anyone, however long they wait.
                 (is (poll-until (lambda () (every-member-sees-voters-p (list founder h2 h3) 3)) :timeout 20)
                     "both joiners have become voters")
                 (gr8s.ha::stop-ha-control-plane founder)
                 (is (poll-until
                      (lambda () (= 1 (count-if #'gr8s.ha::ha-control-plane-leader-p
                                                (list h2 h3))))
                      :timeout 15)
                     "the surviving voters elect a leader after the founder stops")
                 (let* ((new-leader (find-if #'gr8s.ha::ha-control-plane-leader-p
                                             (list h2 h3)))
                        (new-store (gr8s.ha::ha-control-plane-store new-leader)))
                   (is-true (gr8s.resources::current-pki-authority-envelope new-store)
                            "the new leader retained the encrypted authority record")
                   (gr8s.server::update-replicated-pki-authority
                    new-store "service-account-key" :prepare)
                   (is (poll-until
                        (lambda ()
                          (let ((files
                                  (mapcar
                                   (lambda (root)
                                     (merge-pathnames
                                      "pki/service-account-signing-key.json" root))
                                   (list p2 p3))))
                            (and (every #'probe-file files)
                                 (string= (uiop:read-file-string (first files))
                                          (uiop:read-file-string (second files))))))
                        :timeout 15)
                       "a post-failover signing-key transition converges on both survivors")))
            (gr8s.ha::stop-ha-control-plane h3)
            (gr8s.ha::stop-ha-control-plane h2)))))))

(test a-new-clusters-members-share-the-founders-front-proxy-ca
  (with-founded-cluster (founder founder-pki)
    (with-temporary-store (store path)
      (let ((founder-store (gr8s.ha::ha-control-plane-store founder))
            (joiner nil))
        (unwind-protect
             (progn
               (gr8s.server::ensure-ha-pki-authority founder-store founder founder-pki)
               (setf joiner (join-control-plane founder store path "cp2"))
               ;; As serve does: extract the record, then start the aggregator.
               (gr8s.server::ensure-ha-pki-authority store joiner (raft-tls-test-pki path))
               (multiple-value-bind (ca certificate)
                   (gr8s.apiserver::ensure-front-proxy-credentials (raft-tls-test-pki path))
                 (is (string= (uiop:read-file-string
                               (merge-pathnames "pki/front-proxy-ca.crt" (gr8s.store::pod-store-path founder-store)))
                              (uiop:read-file-string ca))
                     "the joiner made a front-proxy CA of its own")
                 (is-true (gr8s.apiserver::front-proxy-client-signed-p certificate ca))))
          (when joiner (gr8s.ha::stop-ha-control-plane joiner)))))))

(test agents-keep-working-after-failing-over-to-another-control-plane
  (with-founded-cluster (founder node-pki)
    (with-temporary-store (store path)
      (let ((joiner (join-control-plane founder store path "cp2")))
        (unwind-protect
             (let ((joined-pki (raft-tls-test-pki path)))
               (is (equal (gr8s.security::cluster-pki-ca-fingerprint node-pki)
                          (gr8s.security::cluster-pki-ca-fingerprint joined-pki)))
               (multiple-value-bind (certificate key) (enroll-test-worker node-pki path)
                 (is (gr8s.security::verify-node-certificate joined-pki (uiop:read-file-string certificate) "worker")
                     "the other control plane accepts the worker")
                 ;; The worker connects as it would after a failover, holding only the
                 ;; CA from its first enrollment, and each side checks the other.
                 (let* ((server (gr8s.apiserver::start-node-grpc-server store :pki joined-pki :port 0))
                        (ca (gr8s.security::cluster-pki-ca-certificate-path node-pki)))
                   (unwind-protect
                        (let ((channel (gr8s.security::make-node-tls-channel
                                        "127.0.0.1" (gr8s.apiserver::node-grpc-server-port server)
                                        :timeout 10 :ca-certificate-path ca
                                        :certificate-path certificate :private-key-path key)))
                          (is (not (null channel)))
                          (ignore-errors (ag-grpc:channel-close channel)))
                     (gr8s.apiserver::stop-node-grpc-server server)))))
          (gr8s.ha::stop-ha-control-plane joiner))))))

(test a-state-directory-with-another-ca-refuses-to-join
  (with-founded-cluster (founder)
    (with-temporary-store (store path)
      (declare (ignorable store))
      (let* ((existing (raft-tls-test-pki path))
             (fingerprint (gr8s.security::cluster-pki-ca-fingerprint existing))
             (root (merge-pathnames "pki/" (uiop:ensure-directory-pathname path)))
             (raft-pki (member-raft-pki founder))
             (reason (handler-case
                         (gr8s.security::ensure-joining-control-plane-pki
                          root "cp2" "127.0.0.1" (control-plane-port founder)
                          :node-name "cp2" :token (gr8s.security::create-join-token raft-pki "cp2" :role :voter)
                          :ca-pin (gr8s.security::cluster-pki-ca-fingerprint raft-pki))
                       (gr8s.security::pki-error (condition) (gr8s.security::pki-error-reason condition)))))
        (is (equal "node-ca-conflict" reason))
        (is (equal fingerprint (gr8s.security::cluster-pki-ca-fingerprint (raft-tls-test-pki path))))
        (is (null (probe-file (gr8s.security::raft-member-certificate-path (merge-pathnames "raft/" root))))
            "a refused member isn't left half enrolled")))))

(test serve-join-flags-enroll-under-the-node-name
  ;; The token is bound to the name in --node-name; there is no separate Raft node name.
  (with-founded-cluster (founder)
    (let* ((raft-pki (member-raft-pki founder))
           (join (format nil "127.0.0.1:~D" (control-plane-port founder)))
           (pin (gr8s.security::cluster-pki-ca-fingerprint raft-pki)))
      (with-temporary-store (store path)
        (declare (ignorable store))
        (let ((state (uiop:ensure-directory-pathname path)))
          (gr8s.server::ensure-control-plane-pki
           state (gr8s.server::parse-serve-options
                  (list "--join" join "--node-name" "cp2" "--ca-pin" pin
                        "--token" (gr8s.security::create-join-token raft-pki "cp2" :role :voter))))
          (is (probe-file (gr8s.security::raft-member-certificate-path (merge-pathnames "pki/raft/" state))))))
      (with-temporary-store (store path)
        (declare (ignorable store))
        (signals error
          (gr8s.server::ensure-control-plane-pki
           (uiop:ensure-directory-pathname path)
           (gr8s.server::parse-serve-options
            (list "--join" join "--node-name" "cp4" "--ca-pin" pin
                  "--token" (gr8s.security::create-join-token raft-pki "cp3" :role :voter)))))))))

(test the-same-node-ca-can-be-installed-again
  (with-temporary-store (store path)
    (declare (ignorable store))
    (let* ((pki (raft-tls-test-pki path))
           (certificate (uiop:read-file-string (gr8s.security::cluster-pki-ca-certificate-path pki)))
           (key (uiop:read-file-string (gr8s.security::cluster-pki-ca-private-key-path pki))))
      (finishes (gr8s.security::install-shared-node-ca (gr8s.security::cluster-pki-root pki) certificate key))
      (is (equal key (uiop:read-file-string (gr8s.security::cluster-pki-ca-private-key-path pki)))))))

(test witnesses-do-not-receive-the-node-ca
  (with-founded-cluster (founder)
    (with-temporary-store (store path)
      (declare (ignorable store))
      (let* ((state (uiop:ensure-directory-pathname path))
             (raft-pki (member-raft-pki founder))
             (node-root (merge-pathnames "pki/" state)))
        (gr8s.security::enroll-raft-member (merge-pathnames "raft/" state) "w1" "127.0.0.1" (control-plane-port founder)
                                  :role :witness :node-name "w1" :node-root node-root
                                  :token (gr8s.security::create-join-token raft-pki "w1" :role :witness)
                                  :ca-pin (gr8s.security::cluster-pki-ca-fingerprint raft-pki))
        (is (probe-file (gr8s.security::raft-member-certificate-path (merge-pathnames "raft/" state))))
        (is (null (probe-file (gr8s.security::raft-ca-certificate-path node-root))))
        (is (null (probe-file (gr8s.security::raft-ca-key-path (merge-pathnames "raft/" state)))))))))

(test voters-renew-their-own-certificates-in-their-last-30-days
  (with-founded-cluster (founder)
    (with-temporary-store (store path)
      (let ((joiner (join-control-plane founder store path "cp2")))
        (unwind-protect
             (let* ((member (gr8s.ha::ha-control-plane-member founder))
                    (credentials (control-plane-credentials founder))
                    (before (member-certificate-fingerprint credentials))
                    (key (uiop:read-file-string (gr8s.security::raft-credentials-key-path credentials)))
                    (remaining (- (gr8s.security::raft-certificate-not-after credentials) (get-universal-time))))
               (is (< (* 360 24 60 60) remaining (* 366 24 60 60)) "the certificate lasts about a year")
               (is (bt:thread-alive-p (gr8s.raft.transport::raft-member-renewal-thread member)))
               (is (not (gr8s.security::raft-certificate-expiring-p credentials (get-universal-time))))
               (is (gr8s.security::raft-certificate-expiring-p credentials (far-future)))
               (gr8s.security::raft-member-renew-if-needed member)
               (is (equalp before (member-certificate-fingerprint credentials)) "it isn't due yet")
               (gr8s.security::raft-member-renew-if-needed member (far-future))
               (let ((after (member-certificate-fingerprint credentials)))
                 (is (not (equalp before after)))
                 (is (equal key (uiop:read-file-string (gr8s.security::raft-credentials-key-path credentials))))
                 (is (equalp after (presented-certificate-fingerprint (control-plane-credentials joiner)
                                                                      (control-plane-port founder)))
                     "new connections get the renewed certificate without a restart"))
               ;; The cluster still commits, and the renewed certificate authenticates.
               (multiple-value-bind (result committed) (gr8s.raft.transport::raft-member-propose-sync member '(:noop) :timeout 15)
                 (declare (ignore result))
                 (is (eq t committed)))
               (is (equalp (member-certificate-fingerprint (control-plane-credentials joiner))
                           (presented-certificate-fingerprint credentials (control-plane-port joiner)))))
          (gr8s.ha::stop-ha-control-plane joiner))))))

(test witnesses-renew-through-a-voter
  (with-founded-cluster (founder)
    (with-temporary-store (store path)
      (declare (ignorable store))
      (with-joined-witness (witness founder path)
        (let* ((credentials (gr8s.raft.transport::raft-member-credentials witness))
               (before (member-certificate-fingerprint credentials)))
          (is (null (gr8s.security::raft-credentials-pki credentials)) "a witness can't sign for itself")
          (gr8s.security::raft-member-renew-if-needed witness (far-future))
          (is (not (equalp before (member-certificate-fingerprint credentials))))
          (is (equalp (member-certificate-fingerprint credentials)
                      (presented-certificate-fingerprint (control-plane-credentials founder)
                                                         (gr8s.raft.transport::raft-member-port witness)))))))))

(test a-failed-renewal-is-reported-and-keeps-the-certificate
  (with-founded-cluster (founder)
    (with-temporary-store (store path)
      (declare (ignorable store))
      (let* ((raft-pki (member-raft-pki founder))
             (credentials (gr8s.security::ensure-raft-joiner-credentials
                           (merge-pathnames "raft/" (uiop:ensure-directory-pathname path))
                           "w1" "127.0.0.1" (control-plane-port founder)
                           :role :witness :node-name "w1"
                           :token (gr8s.security::create-join-token raft-pki "w1" :role :witness)
                           :ca-pin (gr8s.security::cluster-pki-ca-fingerprint raft-pki)))
             ;; This member never joined, so it has no peer to ask.
             (lonely (gr8s.raft.transport::start-raft-member "w1" :apply-fn (lambda (c) (declare (ignore c)) nil)
                                                   :credentials credentials))
             (before (member-certificate-fingerprint credentials)))
        (unwind-protect
             (let ((report (with-output-to-string (*error-output*)
                             (finishes (gr8s.security::raft-member-renew-if-needed lonely (far-future))))))
               (is (search "couldn't be renewed" report))
               (is (equalp before (member-certificate-fingerprint credentials))))
          (gr8s.raft.transport::stop-raft-member lonely))))))

(test renewal-needs-a-current-member-and-its-own-name
  (with-founded-cluster (founder)
    (with-temporary-store (store path)
      (declare (ignorable store))
      (with-joined-witness (witness founder path)
        (let* ((credentials (gr8s.raft.transport::raft-member-credentials witness))
               (key (gr8s.security::raft-credentials-key-path credentials))
               (other-key (merge-pathnames "other.key" (uiop:ensure-directory-pathname path)))
               (port (control-plane-port founder))
               (pin (gr8s.security::cluster-pki-ca-fingerprint (member-raft-pki founder))))
          (is (not (rejected-p (lambda () (request-renewal credentials port "w1" key))))
              "the same request works for the member itself")
          (is (rejected-p (lambda () (request-renewal credentials port "cp1" other-key)))
              "a member can't get a certificate in another's name")
          (is (rejected-p
               (lambda ()
                 (let ((channel (gr8s.security::make-node-tls-channel "127.0.0.1" port :timeout 5 :ca-pin pin)))
                   (unwind-protect
                        (gr8s.node.v1::raft-transport-renew-member
                         (gr8s.node.v1::make-raft-transport-stub channel)
                         (make-instance 'gr8s.node.v1::renew-member-request
                                        :certificate-request (gr8s.security::generate-node-key-and-csr "w1" key))
                         :timeout 5)
                     (ignore-errors (ag-grpc:channel-close channel))))))
              "no certificate")
          ;; Removal is leader-only. A TLS request above can span a leadership
          ;; change, so retry until committed membership reflects the removal.
          (let ((member (gr8s.ha::ha-control-plane-member founder)))
            (is (poll-until
                 (lambda ()
                   (or (null (assoc "w1" (gr8s.raft.transport::raft-cluster-members member)
                                    :test #'equal))
                       (progn
                         (gr8s.raft.transport::raft-cluster-remove-member member "w1")
                         nil)))
                 :timeout 15)
                "membership removal must commit before checking renewal denial"))
          (is (rejected-p (lambda () (request-renewal credentials port "w1" key)))
              "a removed member's certificate must be left to run out"))))))

(test a-removed-member-can-not-disrupt-the-cluster
  ;; podster-g4nm.38: the certificate outlives the membership, so membership is
  ;; checked on every message, not only at the handshake.
  (with-founded-cluster (founder)
    (with-temporary-store (store path)
      (declare (ignorable store))
      (with-joined-witness (witness founder path)
        (let ((credentials (gr8s.raft.transport::raft-member-credentials witness))
              (member (gr8s.ha::ha-control-plane-member founder)))
          (flet ((deliver (message)
                   (deliver-through (gr8s.security::make-raft-channel credentials "127.0.0.1"
                                                                      (control-plane-port founder) 5)
                                    message)))
            (is (not (rejected-p (lambda () (deliver (attack-message "w1" 0)))))
                "a current member is heard")
            (is (poll-until
                 (lambda ()
                   (or (null (assoc "w1" (gr8s.raft.transport::raft-cluster-members member) :test #'equal))
                       (progn (gr8s.raft.transport::raft-cluster-remove-member member "w1") nil)))
                 :timeout 15)
                "membership removal must commit before the removed member speaks")
            (let ((term (control-plane-term founder)))
              (is (rejected-p (lambda () (deliver (attack-message "w1")))))
              (is (= term (control-plane-term founder))
                  "the removed member's message didn't reach the Raft core"))))))))

(defun raft-channel-read-limit (channel)
  "Seconds the socket under CHANNEL lets one read wait."
  (sb-impl::fd-stream-timeout
   (usocket:socket-stream (ag-http2:connection-socket (ag-grpc:channel-connection channel)))))

(test a-raft-link-lets-a-call-wait-as-long-as-the-call-allows
  ;; podster-kiw: the link connected with a two-second timeout, which usocket also
  ;; gave to every read. A peer has minutes to answer the last chunk of a
  ;; snapshot, because it installs the snapshot first; the socket gave up after
  ;; two seconds, the leader never learned that the peer had caught up, and on a
  ;; cluster taking writes it sent snapshot after snapshot for ever. Only the TLS
  ;; path behaves this way, so only a test over TLS sees it.
  (with-founded-cluster (founder)
    (let ((credentials (control-plane-credentials founder)) (port (control-plane-port founder)))
      (flet ((limit (&rest options)
               (let ((channel (apply #'gr8s.security::make-raft-channel credentials "127.0.0.1" port 2 options)))
                 (unwind-protect (raft-channel-read-limit channel)
                   (ignore-errors (ag-grpc:channel-close channel))))))
        (is (= 2 (limit)) "unless told otherwise, the connect timeout is also the read limit")
        (is (= 400 (limit :read-timeout 400)))))
    (with-temporary-store (witness-store witness-state)
      (declare (ignore witness-store))
      (with-joined-witness (witness founder witness-state)
        (let ((member (gr8s.ha::ha-control-plane-member founder)))
          (flet ((link-channel ()
                   (let ((link (gethash "w1" (gr8s.raft.transport::raft-member-links member))))
                     (and link (gr8s.raft.transport::raft-peer-link-channel link)))))
            (is (poll-until #'link-channel :timeout 20) "the founder opened a link to the witness")
            (let ((channel (link-channel)))
              (when channel
                (is (> (raft-channel-read-limit channel)
                       gr8s.raft.transport::*raft-artifact-completion-timeout*)
                    "a read on the link outlasts the longest deadline a call on it is given")))))))))
