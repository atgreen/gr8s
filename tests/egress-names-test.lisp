;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Prove policy DNS with synthetic addresses (podster-wv1w.8): an allowed name is
;;;; answered with an address from the reserved range that stands for the name, the
;;;; real addresses behind it are the public ones the trusted resolver returned, an
;;;; expired mapping is refreshed on connect and never used stale, and only Pods with a
;;;; hostname allowlist are put in synthetic mode.

(in-package #:gr8s/tests)
(def-suite egress-names :in gr8s)
(in-suite egress-names)

(test egress-synthetic-range-and-pinnable-addresses
  (is-true (gr8s.network::egress-synthetic-address-p "198.18.0.5"))
  (is-true (gr8s.network::egress-synthetic-address-p "198.19.255.1"))
  (is-false (gr8s.network::egress-synthetic-address-p "198.20.0.1"))
  (is-false (gr8s.network::egress-synthetic-address-p "10.0.0.1"))
  (is-false (gr8s.network::egress-synthetic-address-p "2001:db8::1"))
  ;; Only public IPv4 may be pinned: the cluster's own ranges stay under address
  ;; policy, and the synthetic range is never a destination.
  (is-true (gr8s.network::egress-pinnable-address-p "203.0.113.5"))
  (dolist (address '("10.1.2.3" "127.0.0.1" "169.254.1.1" "192.168.1.1" "100.64.0.1"
                     "198.18.0.9" "0.0.0.0" "224.0.0.1" "255.255.255.255" "2001:db8::1" "nonsense"))
    (is-false (gr8s.network::egress-pinnable-address-p address) "~A was pinnable" address)))

(test egress-names-answer-allowed-names-with-a-synthetic-address
  (let ((answers '(("api.example.com" ("203.0.113.5" "10.0.0.9" "203.0.113.6") 300 0)
                   ("other.example.com" ("198.51.100.7") 10 0))))
    (let ((table (egress-test-name-table (lambda () answers))))
      (multiple-value-bind (address ttl) (gr8s.network::egress-name-answer table "API.example.com.")
        (is-true (gr8s.network::egress-synthetic-address-p address))
        ;; The TTL is bounded so a mapping is refreshed often.
        (is (= gr8s.network::+egress-synthetic-ttl+ ttl))
        ;; The same name keeps its address; another name gets another.
        (is (equal address (gr8s.network::egress-name-answer table "api.example.com")))
        (multiple-value-bind (other other-ttl) (gr8s.network::egress-name-answer table "other.example.com")
          (is (not (equal address other)))
          (is (= 10 other-ttl)))
        ;; The address leads back to the name and the public addresses only.
        (multiple-value-bind (name addresses) (gr8s.network::egress-name-for-connect table address)
          (is (equal "api.example.com" name))
          (is (equal '("203.0.113.5" "203.0.113.6") addresses)))))))

(test egress-names-refuse-what-they-cannot-pin
  (let ((table (egress-test-name-table
                (lambda () '(("internal.example.com" ("10.0.0.9" "127.0.0.1") 60 0)
                             ("missing.example.com" () 60 3))))))
    ;; Only private addresses: refused rather than proxied past address policy.
    (is (equal '(nil 5) (multiple-value-list (gr8s.network::egress-name-answer table "internal.example.com"))))
    ;; NXDOMAIN passes through; a resolver failure is SERVFAIL.
    (is (equal '(nil 3) (multiple-value-list (gr8s.network::egress-name-answer table "missing.example.com"))))
    (is (equal '(nil 2) (multiple-value-list (gr8s.network::egress-name-answer table "down.example.com"))))
    ;; An address nobody was given names nothing.
    (is (null (gr8s.network::egress-name-for-connect table "198.18.200.1")))
    (is (null (gr8s.network::egress-name-for-connect table "203.0.113.5")))))

(test egress-names-refresh-an-expired-mapping-on-connect-and-never-use-it-stale
  (let* ((now 1000)
         (answers (list (list "api.example.com" '("203.0.113.5") 30 0))))
    (multiple-value-bind (table calls)
        (egress-test-name-table (lambda () answers) :clock (lambda () now))
      (let ((address (gr8s.network::egress-name-answer table "api.example.com")))
        (is (= 1 (gethash "api.example.com" calls)))
        ;; Within the TTL: no lookup.
        (incf now 10)
        (is (equal '("203.0.113.5") (nth-value 1 (gr8s.network::egress-name-for-connect table address))))
        (is (= 1 (gethash "api.example.com" calls)))
        ;; Past it, a connect refreshes the mapping in place.
        (incf now 60)
        (setf answers (list (list "api.example.com" '("203.0.113.9") 30 0)))
        (is (equal '("203.0.113.9") (nth-value 1 (gr8s.network::egress-name-for-connect table address))))
        (is (= 2 (gethash "api.example.com" calls)))
        ;; A failed refresh fails the connect, and is not retried at once.
        (incf now 60)
        (setf answers '())
        (is (null (gr8s.network::egress-name-for-connect table address)))
        (is (null (gr8s.network::egress-name-for-connect table address)))
        (is (= 3 (gethash "api.example.com" calls)))
        ;; The allocation outlives the failure: once the name resolves again, the
        ;; address a client cached still reaches it.
        (incf now 2)
        (setf answers (list (list "api.example.com" '("203.0.113.10") 30 0)))
        (is (equal '("api.example.com" ("203.0.113.10"))
                   (multiple-value-list (gr8s.network::egress-name-for-connect table address))))
        (is (equal address (gr8s.network::egress-name-answer table "api.example.com")))))))

(test egress-names-reuse-only-addresses-idle-past-the-grace
  (let* ((now 1000)
         (table (gr8s.network::make-egress-name-table
                 :resolve (lambda (name) (declare (ignore name)) (values '("203.0.113.5") 30 0))
                 :clock (lambda () now) :capacity 2)))
    (let ((a (gr8s.network::egress-name-answer table "a.example.com"))
          (b (gr8s.network::egress-name-answer table "b.example.com")))
      (is (not (equal a b)))
      ;; Full, and both still within the grace a cached answer may be used for: refused.
      (is (equal '(nil 2) (multiple-value-list (gr8s.network::egress-name-answer table "c.example.com"))))
      ;; Long idle: the least recently used address goes to the new name.
      (incf now (1+ gr8s.network::+egress-synthetic-reuse-grace+))
      (gr8s.network::egress-name-for-connect table b)
      (is (equal a (gr8s.network::egress-name-answer table "c.example.com")))
      (is (equal "c.example.com" (gr8s.network::egress-name-for-connect table a))))))

(test egress-synthetic-mode-is-for-pods-with-a-hostname-allowlist
  (let ((agent (first *cnp-pods*)) (web (second *cnp-pods*)) (cnps (cnp-claude-policies)))
    (is-true (gr8s.network::pod-egress-synthetic-p agent cnps))
    (is-false (gr8s.network::pod-egress-synthetic-p web cnps))
    ;; Without an allowlist a Pod sees real answers -- unless gr8 made it: a gr8
    ;; sandbox is always synthetic (podster-1mzb).
    (is-false (gr8s.network::pod-egress-synthetic-p web '()))
    (is-true (gr8s.network::pod-egress-synthetic-p agent '()))))

(test egress-capture-records-each-pods-mode
  ;; 1: captured by a SecurityProfile alone, admitted by SNI/Host; 2: synthetic mode.
  (let ((contents (gr8s.network::egress-capture-contents
                   '(("10.88.0.5" . 2) ("10.88.0.6" . 1) ("10.88.0.7" . 2))
                   (lambda (address) (cdr (assoc address '(("10.88.0.5" . 11) ("10.88.0.6" . 12)) :test #'equal))))))
    (is (equalp (list (cons (gr8s.network::%egress-u64-le 11) #(2))
                      (cons (gr8s.network::%egress-u64-le 12) #(1)))
                contents))))

(test egress-a-synthetic-mode-pod-may-reach-the-synthetic-range
  (multiple-value-bind (isolated entries)
      (gr8s.network::pod-policy-entries (first *cnp-pods*) '() (cnp-claude-policies) :egress)
    (is-true isolated)
    (is (equal '((6 nil nil)) (cnp-ports-for entries gr8s.network::+egress-synthetic-cidr+)))))

(test egress-the-synthetic-range-is-reserved
  (signals gr8s.network::cni-error
    (gr8s.agent::validate-node-pool-config (gr8s.agent::make-node-pool-config "198.18.0.0/16" 24)))
  (signals gr8s.network::cni-error
    (gr8s.agent::validate-node-pool-config (gr8s.agent::make-node-pool-config "198.16.0.0/12" 24)))
  (with-temporary-store (store path)
    (values path)
    (signals kubernetes-error
      (gr8s.resources::create-core-resource
       store "servicecidrs"
       (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "bench")
                                    "spec" (gr8s.resources::core-object "cidrs" (vector "198.19.0.0/24")))
       nil))
    (is (gr8s.resources::create-core-resource
         store "servicecidrs"
         (gr8s.resources::core-object "metadata" (gr8s.resources::core-object "name" "fine")
                                      "spec" (gr8s.resources::core-object "cidrs" (vector "198.20.0.0/24")))
         nil))))

;;; podster-uevw: egress capture's maps are the service load balancer's, and are
;;; checked by its specs, which must be the program's own.

(defun egress-map-kernel-info (type key-size value-size max-entries flags)
  "bpf_map_info's first 24 bytes as the kernel reports them."
  (let ((info (make-array 24 :element-type '(unsigned-byte 8) :initial-element 0)))
    (loop for (offset value) in `((0 ,type) (8 ,key-size) (12 ,value-size) (16 ,max-entries) (20 ,flags))
          do (dotimes (i 4) (setf (aref info (+ offset i)) (ldb (byte 8 (* 8 i)) value))))
    info))

(test egress-capture-map-specs-are-the-load-balancers-own
  (let ((compiled (gr8s.network::compile-service-lb)))
    (flet ((type-number (type) (if (integerp type) type (whistler/compiler:resolve-map-type type))))
      (dolist (spec gr8s.network::+egress-pinned-map-specs+)
        (let ((program (find (getf spec :name) compiled :key (lambda (s) (getf s :name)) :test #'string=)))
          (is (not (null program)) "~A is one of the program's maps" (getf spec :name))
          (when program
            (is (= (type-number (getf spec :type)) (type-number (getf program :type))) "~A type" (getf spec :name))
            (dolist (field '(:key-size :value-size :max-entries :flags))
              (is (eql (getf spec field) (getf program field)) "~A ~A" (getf spec :name) field))))))))

(test egress-capture-opens-a-pinned-map-of-the-right-schema-and-refuses-another
  (let ((map (gr8s.network::egress-pinned-map-info
              7 "gr8s_egress_exempt_v4"
              :object-info (lambda (fd) (declare (ignore fd)) (egress-map-kernel-info 11 8 1 256 1)))))
    (is (equal "gr8s_egress_exempt_v4" (whistler/loader:map-info-name map)))
    (is (= 7 (whistler/loader:map-info-fd map))))
  (signals error
    (gr8s.network::egress-pinned-map-info
     7 "gr8s_egress_exempt_v4"
     :object-info (lambda (fd) (declare (ignore fd)) (egress-map-kernel-info 11 8 1 128 1))))
  (signals error (gr8s.network::egress-pinned-map-info 7 "netpol_egress_cidr")))

(test a-fixed-name-is-pinned-to-its-private-address
  ;; podster-1prn: the in-cluster API a gr8 run reaches by name is private; the node
  ;; maps it itself, so the rebinding guard that refuses private answers lets it be.
  (let* ((fixed (make-hash-table :test #'equal))
         (table (progn (setf (gethash "kubernetes.gr8s.internal" fixed) "10.96.0.1")
                       (gr8s.network::make-egress-name-table
                        :fixed fixed
                        :resolve (lambda (name) (declare (ignore name)) (values '("10.96.0.1") 30 0))))))
    (multiple-value-bind (address ttl) (gr8s.network::egress-name-answer table "Kubernetes.gr8s.internal.")
      (is (stringp address))
      (is (plusp ttl))
      (is (equal '("10.96.0.1") (gr8s.network::egress-name-addresses
                                 (gethash "kubernetes.gr8s.internal" (gr8s.network::egress-name-table-by-name table))))))
    ;; Any other name answering privately is still refused.
    (is (equal '(nil 5) (multiple-value-list (gr8s.network::egress-name-answer table "rebind.example.com"))))))

;;; registry.gr8s.internal (podster-zouh): a second fixed name, the cluster's image
;;; registry, chosen by the administrator's label on its Service, never by a resolver.

(defun registry-test-service (name namespace address &key (labelled t) server-name)
  "A ClusterIP Service NAMESPACE/NAME at ADDRESS on port 5000, labelled as the cluster's
registry when LABELLED, annotated with SERVER-NAME when given."
  (let ((metadata (gr8s.resources::core-object "name" name "namespace" namespace)))
    (when labelled
      (setf (gethash "labels" metadata) (gr8s.resources::core-object "gr8s.io/registry" "true")))
    (when server-name
      (setf (gethash "annotations" metadata)
            (gr8s.resources::core-object "gr8s.io/registry-server-name" server-name)))
    (gr8s.resources::core-object
     "apiVersion" "v1" "kind" "Service" "metadata" metadata
     "spec" (gr8s.resources::core-object
             "clusterIP" address
             "selector" (gr8s.resources::core-object "app" name)
             "ports" (vector (gr8s.resources::core-object "port" 5000 "targetPort" 5000))))))

(test the-registry-service-is-the-only-labelled-one
  (let ((zot (registry-test-service "zot" "registry" "10.96.0.20"))
        (other (registry-test-service "harbor" "tools" "10.96.0.30"))
        (unlabelled (registry-test-service "a" "a" "10.96.0.40" :labelled nil))
        (headless (registry-test-service "b" "b" "None")))
    (is (eq zot (gr8s.network::cluster-registry-service (list unlabelled headless zot))))
    ;; A second one makes it ambiguous: no registry, rather than either of them,
    ;; whichever sorts first.
    (is (null (gr8s.network::cluster-registry-service (list other unlabelled headless zot))))
    (is (equal "10.96.0.20" (gr8s.network::cluster-registry-address zot)))
    (is (null (gr8s.network::cluster-registry-service (list unlabelled headless))))
    (is (null (gr8s.network::cluster-registry-address nil)))
    ;; A label valued other than "true" marks nothing.
    (setf (gethash "gr8s.io/registry" (gethash "labels" (gethash "metadata" zot))) "false")
    (is (eq other (gr8s.network::cluster-registry-service (list zot other))))
    ;; The server name: the annotation, else the Service's own DNS name.
    (is (equal "harbor.tools.svc" (gr8s.network::cluster-registry-server-name other)))
    (is (equal "registry.lab.labdroid.net"
               (gr8s.network::cluster-registry-server-name
                (registry-test-service "zot" "registry" "10.96.0.20"
                                       :server-name "Registry.lab.labdroid.net"))))))

(test registry-gr8s-internal-follows-the-labelled-service-and-fails-closed
  (with-temporary-store (store path)
    (declare (ignorable path))
    (gr8s.resources::ensure-default-service-cidr store)
    (let* ((now 1000)
           (resolved '())
           (runtime (gr8s.agent::%make-node-runtime :runtime t :store store))
           (table (gr8s.network::make-egress-name-table
                   :clock (lambda () now)
                   :fixed (lambda (name) (gr8s.agent::node-runtime-fixed-name runtime name))
                   ;; A resolver that would answer the name publicly: never asked.
                   :resolve (lambda (name) (push name resolved) (values '("93.184.216.34") 30 0)))))
      (flet ((pinned ()
               (gr8s.network::egress-name-addresses
                (gethash "registry.gr8s.internal" (gr8s.network::egress-name-table-by-name table)))))
        ;; No labelled Service: no answer, and the resolver isn't asked instead.
        (is (equal '(nil 3) (multiple-value-list
                             (gr8s.network::egress-name-answer table "registry.gr8s.internal"))))
        (gr8s.resources::create-core-resource
         store "services" (registry-test-service "zot" "registry" "10.96.0.20" :labelled nil) "registry")
        (incf now 31)
        (is (equal '(nil 3) (multiple-value-list
                             (gr8s.network::egress-name-answer table "registry.gr8s.internal"))))
        ;; The administrator labels it: the name answers, pinned to its ClusterIP.
        (gr8s.resources::update-core-resource
         store "services" "registry" "zot"
         (lambda (service)
           (setf (gethash "labels" (gethash "metadata" service))
                 (gr8s.resources::core-object "gr8s.io/registry" "true"))
           service))
        (incf now 31)
        (multiple-value-bind (address ttl) (gr8s.network::egress-name-answer table "Registry.gr8s.internal.")
          (is (gr8s.network::egress-synthetic-address-p address))
          (is (plusp ttl))
          (is (equal '("10.96.0.20") (pinned)))
          ;; Another registry replaces it: once the mapping expires, the new one is used.
          (gr8s.resources::delete-core-resource store "services" "registry" "zot")
          (gr8s.resources::create-core-resource
           store "services" (registry-test-service "zot2" "registry" "10.96.0.21") "registry")
          (incf now 31)
          (multiple-value-bind (name addresses) (gr8s.network::egress-name-for-connect table address)
            (is (equal "registry.gr8s.internal" name))
            (is (equal '("10.96.0.21") addresses))))
        ;; The API's fixed name is as before, and a private answer for any other name
        ;; is still refused.
        (is (stringp (gr8s.network::egress-name-answer table "kubernetes.gr8s.internal")))
        (is (null resolved))
        (let ((private (gr8s.network::make-egress-name-table
                        :clock (lambda () now)
                        :fixed (lambda (name) (gr8s.agent::node-runtime-fixed-name runtime name))
                        :resolve (lambda (name) (declare (ignore name)) (values '("10.96.0.20") 30 0)))))
          (is (equal '(nil 5) (multiple-value-list
                               (gr8s.network::egress-name-answer private "registry.lab.labdroid.net")))))))))

(test registry-upstream-is-verified-as-its-server-name-against-the-cluster-ca
  (with-temporary-store (store path)
    (gr8s.resources::ensure-default-service-cidr store)
    (let ((ca (merge-pathnames "ca.crt" path))
          (runtime (gr8s.agent::%make-node-runtime :runtime t :store store)))
      (with-open-file (out ca :direction :output :if-exists :supersede)
        (write-string (ctb-test-ca-pem "registry-upstream") out))
      (setf (gr8s.agent::node-runtime-cluster-ca-path runtime) ca)
      ;; No registry Service: a name with no certificate, which the proxy refuses.
      (multiple-value-bind (name certificates)
          (gr8s.agent::node-runtime-cluster-upstream runtime "10.80.0.5" "registry.gr8s.internal")
        (is (equal "registry.gr8s.internal" name))
        (is (null certificates)))
      (gr8s.resources::create-core-resource
       store "services" (registry-test-service "zot" "registry" "10.96.0.20"
                                               :server-name "registry.lab.labdroid.net")
       "registry")
      (multiple-value-bind (name certificates)
          (gr8s.agent::node-runtime-cluster-upstream runtime "10.80.0.5" "REGISTRY.gr8s.internal")
        (is (equal "registry.lab.labdroid.net" name))
        (is (= 1 (length certificates)))
        (is (equalp (first (gr8s.kube-client::parse-pem-certificates (ctb-test-ca-pem "registry-upstream")))
                    (first certificates))))
      ;; Without its annotation, the Service's own name.
      (gr8s.resources::update-core-resource
       store "services" "registry" "zot"
       (lambda (service) (remhash "annotations" (gethash "metadata" service)) service))
      (is (equal "zot.registry.svc"
                 (gr8s.agent::node-runtime-cluster-upstream runtime "10.80.0.5" "registry.gr8s.internal")))
      ;; Any other host is verified against the system's roots, as before.
      (is (null (gr8s.agent::node-runtime-cluster-upstream runtime "10.80.0.5" "registry.lab.labdroid.net"))))))

(test a-pinned-upstream-with-no-certificate-is-refused
  (let ((proxy (gr8s.controllers::make-egress-proxy
                :decide (lambda (&rest arguments) (declare (ignore arguments)) t)
                :upstream-trust (lambda (peer host) (declare (ignore peer host))
                                  (values "registry.lab.labdroid.net" nil)))))
    (signals error (gr8s.controllers::egress-upstream-tls-stream proxy "10.80.0.5" "registry.gr8s.internal" nil))))

(test the-node-sees-the-registry-label-and-server-name-of-a-service
  (let* ((service (registry-test-service "zot" "registry" "10.96.0.20" :server-name "registry.lab.labdroid.net"))
         (metadata (gethash "metadata" service)))
    (setf (gethash "private" (gethash "annotations" metadata)) "excluded"
          (gethash "team" (gethash "labels" metadata)) "excluded")
    (let ((public (gethash "metadata" (gr8s.kubelet::service-discovery-public-object service))))
      (is (equal "true" (gethash "gr8s.io/registry" (gethash "labels" public))))
      (is (equal "registry.lab.labdroid.net" (gethash "gr8s.io/registry-server-name" (gethash "annotations" public))))
      (is (= 1 (hash-table-count (gethash "labels" public))))
      (is (= 1 (hash-table-count (gethash "annotations" public)))))))

;;; s3.gr8s.internal (podster-0z5p): the cluster's S3 service, by the administrator's
;;; label as the registry is, for multigr8's buckets; plain HTTP only.

(defun s3-test-service (name namespace address &key (labelled t))
  (let ((service (registry-test-service name namespace address :labelled nil)))
    (when labelled
      (setf (gethash "labels" (gethash "metadata" service)) (gr8s.resources::core-object "gr8s.io/s3" "true")))
    service))

(test s3-gr8s-internal-follows-the-labelled-service-and-fails-closed
  (with-temporary-store (store path)
    (declare (ignorable path))
    (gr8s.resources::ensure-default-service-cidr store)
    (let* ((now 1000)
           (resolved '())
           (runtime (gr8s.agent::%make-node-runtime :runtime t :store store))
           (table (gr8s.network::make-egress-name-table
                   :clock (lambda () now)
                   :fixed (lambda (name) (gr8s.agent::node-runtime-fixed-name runtime name))
                   :resolve (lambda (name) (push name resolved) (values '("93.184.216.34") 30 0)))))
      (is (equal '(nil 3) (multiple-value-list (gr8s.network::egress-name-answer table "s3.gr8s.internal"))))
      ;; The registry's label doesn't make an S3 service, nor the reverse.
      (gr8s.resources::create-core-resource store "services" (registry-test-service "zot" "registry" "10.96.0.20") "registry")
      (incf now 31)
      (is (equal '(nil 3) (multiple-value-list (gr8s.network::egress-name-answer table "s3.gr8s.internal"))))
      (gr8s.resources::create-core-resource store "services" (s3-test-service "rustfs" "rustfs" "10.96.0.15") "rustfs")
      (incf now 31)
      (multiple-value-bind (address ttl) (gr8s.network::egress-name-answer table "S3.gr8s.internal.")
        (is (gr8s.network::egress-synthetic-address-p address))
        (is (plusp ttl))
        (multiple-value-bind (name addresses) (gr8s.network::egress-name-for-connect table address)
          (is (equal "s3.gr8s.internal" name))
          (is (equal '("10.96.0.15") addresses))))
      ;; A second labelled Service: no answer, rather than either.
      (gr8s.resources::create-core-resource store "services" (s3-test-service "minio" "tools" "10.96.0.16") "tools")
      (incf now 31)
      (is (equal '(nil 3) (multiple-value-list (gr8s.network::egress-name-answer table "s3.gr8s.internal"))))
      (is (null resolved))
      ;; Over TLS it has no upstream trust, so the proxy refuses it.
      (is (equal '("s3.gr8s.internal" nil)
                 (multiple-value-list (gr8s.agent::node-runtime-cluster-upstream runtime "10.80.0.5" "s3.gr8s.internal")))))))

(test a-nodes-copy-of-a-service-keeps-the-s3-label
  (let ((public (gr8s.kubelet::service-discovery-public-object (s3-test-service "rustfs" "rustfs" "10.96.0.15"))))
    (is (equal "true" (gethash "gr8s.io/s3" (gethash "labels" (gethash "metadata" public)))))
    (is (eq public (gr8s.network::cluster-s3-service (list public))))))
