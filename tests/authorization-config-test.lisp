;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Structured authorization (KEP-3221): the AuthorizationConfiguration is checked as
;;;; upstream checks it, and its ordered chain decides as upstream's does, webhooks
;;;; included: first decision wins, matchConditions, caching and failurePolicy.

(in-package #:gr8s/tests)
(def-suite authorization-config :in gr8s)
(in-suite authorization-config)

(defvar *authz-test-kubeconfig* nil)

(defun authz-test-kubeconfig ()
  "A kubeconfig naming the test webhook server."
  (or *authz-test-kubeconfig*
      (let ((path (format nil "/tmp/gr8s-authz-~D.kubeconfig" (random 1000000000))))
        (with-open-file (out path :direction :output :if-exists :supersede)
          (format out "apiVersion: v1~%kind: Config~%current-context: authz~%clusters:~%- name: authz~%  cluster: {server: \"https://authz.example:8443/authorize\"}~%users:~%- name: authz~%  user: {token: secret}~%contexts:~%- name: authz~%  context: {cluster: authz, user: authz}~%"))
        (setf *authz-test-kubeconfig* path))))

(defun authz-test-webhook (name &rest fields)
  (let ((webhook (gr8s.resources::core-object
                  "timeout" "3s" "authorizedTTL" "5m" "unauthorizedTTL" "30s"
                  "subjectAccessReviewVersion" "v1" "failurePolicy" "NoOpinion"
                  "connectionInfo" (gr8s.resources::core-object "type" "KubeConfigFile"
                                                                "kubeConfigFile" (authz-test-kubeconfig)))))
    (loop for (key value) on fields by #'cddr do (setf (gethash key webhook) value))
    (gr8s.resources::core-object "type" "Webhook" "name" name "webhook" webhook)))

(defun authz-test-config (&rest authorizers)
  (gr8s.resources::core-object "apiVersion" "apiserver.config.k8s.io/v1" "kind" "AuthorizationConfiguration"
                               "authorizers" (coerce authorizers 'vector)))

(test authorization-configuration-is-checked-as-upstream
  (flet ((refused (&rest authorizers)
           (handler-case (progn (gr8s.apiserver::parse-authorization-configuration (apply #'authz-test-config authorizers)) nil)
             (error (condition) (princ-to-string condition))))
         (plain (type name) (gr8s.resources::core-object "type" type "name" name)))
    (let ((chain (gr8s.apiserver::parse-authorization-configuration
                  (authz-test-config (plain "Node" "node") (authz-test-webhook "policy") (plain "RBAC" "rbac")))))
      (is (equal '("Node" "Webhook" "RBAC") (mapcar #'gr8s.apiserver::authorizer-type chain)))
      (let ((webhook (second chain)))
        (is (= 3 (gr8s.apiserver::authorizer-timeout webhook)))
        (is (= 300 (gr8s.apiserver::authorizer-authorized-ttl webhook)))
        (is (equal "/authorize" (gr8s.apiserver::authorizer-path webhook)))))
    (is (search "at least one" (refused)))
    (is (search "Unsupported value" (refused (plain "ABAC" "abac"))))
    (is (search "Duplicate value" (refused (plain "RBAC" "a") (plain "RBAC" "b"))))
    (is (search "Duplicate value" (refused (plain "RBAC" "same") (plain "Node" "same"))))
    (is (search "RFC 1123" (refused (plain "RBAC" "Not_A_Label"))))
    (let ((rbac (plain "RBAC" "rbac")))
      (setf (gethash "webhook" rbac) (gr8s.resources::core-object))
      (is (search "only allowed for type Webhook" (refused rbac))))
    (is (search "failurePolicy" (refused (authz-test-webhook "w" "failurePolicy" "Maybe"))))
    (is (search "timeout" (refused (authz-test-webhook "w" "timeout" "45s"))))
    (is (search "matchConditionSubjectAccessReviewVersion"
                (refused (authz-test-webhook "w" "matchConditions" (vector (gr8s.resources::core-object "expression" "true"))))))
    (is (search "InClusterConfig"
                (refused (authz-test-webhook "w" "connectionInfo" (gr8s.resources::core-object "type" "InClusterConfig")))))))

(test authorizer-chains-decide-in-order-with-webhooks
  (with-temporary-store (store path)
    (values path)
    (let* ((calls '())
           (answer (lambda (spec)
                     (let ((attributes (gethash "resourceAttributes" spec)))
                       (cond ((null attributes) (gr8s.resources::core-object))
                             ((equal "nodes" (gethash "resource" attributes))
                              (gr8s.resources::core-object "allowed" nil "denied" t))
                             ((equal "secrets" (gethash "resource" attributes))
                              (gr8s.resources::core-object "allowed" t))
                             (t (gr8s.resources::core-object "allowed" nil))))))
           (failing nil)
           (gr8s.apiserver::*authorization-webhook-call*
             (lambda (authorizer review)
               (declare (ignore authorizer))
               (push (gethash "spec" review) calls)
               (when failing (error "connection refused"))
               (gr8s.resources::core-object "status" (funcall answer (gethash "spec" review)))))
           (ann (gr8s.resources::make-api-user-identity :username "ann" :groups (vector "dev" "system:authenticated")))
           (saved gr8s.resources::*authorizer-chain*))
      (unwind-protect
           (flet ((install (&rest authorizers)
                    (gr8s.apiserver::install-authorization-configuration
                     (gr8s.apiserver::parse-authorization-configuration (apply #'authz-test-config authorizers))))
                  (allowed (identity verb resource &key (namespace "team") url)
                    (gr8s.resources::service-account-authorized-p store identity verb "" resource nil namespace url)))
             (install (authz-test-webhook "policy") (gr8s.resources::core-object "type" "RBAC" "name" "rbac"))
             ;; The webhook allows secrets, which RBAC wouldn't.
             (is-true (allowed ann "get" "secrets"))
             (let ((spec (first calls)))
               (is (equal "ann" (gethash "user" spec)))
               (is (equal "team" (gethash "namespace" (gethash "resourceAttributes" spec)))))
             ;; A webhook denial stops the chain, even for system:authenticated's own grants.
             (is-false (allowed ann "get" "nodes"))
             ;; No opinion passes on to RBAC, which grants self reviews to everyone.
             (is-true (gr8s.resources::service-account-authorized-p
                       store ann "create" "authorization.k8s.io" "selfsubjectaccessreviews" nil nil))
             (is-false (allowed ann "get" "configmaps"))
             ;; Decisions are cached: asking again doesn't call the webhook.
             (let ((count (length calls)))
               (is-true (allowed ann "get" "secrets"))
               (is (= count (length calls))))
             ;; Subresources and non-resource URLs are sent as upstream sends them.
             (allowed ann "get" "pods/log")
             (is (equal "log" (gethash "subresource" (gethash "resourceAttributes" (first calls)))))
             (allowed ann "get" nil :namespace nil :url "/metrics")
             (is (equal "/metrics" (gethash "path" (gethash "nonResourceAttributes" (first calls)))))
             ;; system:masters is always allowed, before any authorizer.
             (install (gr8s.resources::core-object "type" "AlwaysDeny" "name" "deny"))
             (is-false (allowed ann "get" "pods"))
             (is-true (allowed (gr8s.resources::make-api-user-identity :username "root" :groups (vector "system:masters"))
                               "delete" "nodes"))
             ;; matchConditions choose which requests reach the webhook.
             (install (authz-test-webhook "scoped" "matchConditionSubjectAccessReviewVersion" "v1"
                                          "matchConditions" (vector (gr8s.resources::core-object
                                                                     "expression" "request.resourceAttributes.namespace == 'team'"))))
             (setf calls '())
             (is-true (allowed ann "get" "secrets"))
             (is-false (allowed ann "get" "secrets" :namespace "other"))
             (is (= 1 (length calls)))
             ;; failurePolicy: a failing webhook has no opinion, or denies.
             (setf failing t)
             (install (authz-test-webhook "open" "failurePolicy" "NoOpinion") (gr8s.resources::core-object "type" "AlwaysAllow" "name" "allow"))
             (is-true (allowed ann "get" "pods"))
             (install (authz-test-webhook "closed" "failurePolicy" "Deny") (gr8s.resources::core-object "type" "AlwaysAllow" "name" "allow"))
             (is-false (allowed ann "get" "pods")))
        (setf gr8s.resources::*authorizer-chain* saved)))))

(test authorization-configuration-reloads-and-is-measured
  (let ((path (format nil "/tmp/gr8s-authz-~D.yaml" (random 1000000000)))
        (saved gr8s.resources::*authorizer-chain*))
    (flet ((write-config (text) (with-open-file (out path :direction :output :if-exists :supersede) (write-string text out)))
           (metrics () (gr8s.apiserver::authorization-metrics-text)))
      (unwind-protect
           (with-temporary-store (store directory)
             (values directory)
             (let ((deny "apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
- {type: AlwaysDeny, name: deny}
")
                   (allow "apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers:
- {type: AlwaysAllow, name: allow}
")
                   (ann (gr8s.resources::make-api-user-identity :username "ann" :groups (vector "system:authenticated"))))
               (write-config deny)
               (is (equal deny (gr8s.apiserver::reload-authorization-configuration path nil)))
               (is-false (gr8s.resources::service-account-authorized-p store ann "get" "" "pods" nil "default"))
               ;; A valid change takes effect; an invalid one is refused and the chain kept.
               (write-config allow)
               (is (equal allow (gr8s.apiserver::reload-authorization-configuration path deny)))
               (is-true (gr8s.resources::service-account-authorized-p store ann "get" "" "pods" nil "default"))
               (write-config "apiVersion: apiserver.config.k8s.io/v1
kind: AuthorizationConfiguration
authorizers: []
")
               (is (equal allow (gr8s.apiserver::reload-authorization-configuration path allow)))
               (is-true (gr8s.resources::service-account-authorized-p store ann "get" "" "pods" nil "default"))
               ;; The decisions and reloads are counted as upstream names them.
               (let ((text (metrics)))
                 (is (search "apiserver_authorization_decisions_total{decision=\"allowed\",name=\"allow\",type=\"AlwaysAllow\"}" text))
                 (is (search "apiserver_authorization_decisions_total{decision=\"denied\",name=\"deny\",type=\"AlwaysDeny\"}" text))
                 (is (search "apiserver_authorization_config_controller_automatic_reloads_total{apiserver_id_hash=" text))
                 (is (search "status=\"failure\"" text))
                 (is (search "apiserver_authorization_config_controller_automatic_reload_last_timestamp_seconds" text)))))
        (setf gr8s.resources::*authorizer-chain* saved)
        (ignore-errors (delete-file path))))))
