;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Prove the Gr8Run resource's validation (multigr8-1uy.1): a run declared to
;;;; gr8s, as gr8 or multigr8 creates it, in gr8's policy format, holding no secret.
;;;; What runs on the host around a laptop run (run.before/after, the desktop) and
;;;; where gr8 reads a credential's value there (from:) have no place in it.

(in-package #:gr8s/tests)
(def-suite gr8run :in gr8s)
(in-suite gr8run)

(defun gr8run-object (policy &key (pod "\"s-x\"") (command "\"claude\""))
  (com.inuoe.jzon:parse
   (format nil "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"Gr8Run\",
                 \"metadata\":{\"name\":\"s-x\",\"namespace\":\"agents\"},
                 \"spec\":{\"pod\":~A,\"command\":~A,\"policy\":~A}}" pod command policy)))

(defun normalize-gr8run (policy &rest keys)
  (gr8s.resources::normalize-core-resource "gr8runs" (apply #'gr8run-object policy keys) "agents" "s-x" nil))

(test gr8run-is-stored
  (let ((stored (normalize-gr8run
                 "{\"hosts\":[\"api.anthropic.com\",\"*.github.com\"],\"refuse\":[\"evil.example\"],
                   \"hide\":[\".env\"],
                   \"home\":{\"readWrite\":[\".claude\"],\"placeholders\":[\".claude/.credentials.json\"]},
                   \"env\":{\"CI\":\"1\"},
                   \"egress\":{\"tls\":\"Terminate\"},
                   \"credentials\":[
                     {\"secretRef\":{\"name\":\"anthropic\",\"key\":\"token\"},\"hosts\":[\"api.anthropic.com\"],
                      \"header\":\"x-api-key\",\"template\":\"{{ .Token }}\",\"env\":\"ANTHROPIC_API_KEY\",
                      \"prefix\":\"sk_\",\"ttl\":\"30m\",\"paths\":[\"/v1/\",\"=/health\"],\"methods\":[\"POST\"]},
                     {\"kind\":\"sshKey\",\"secretRef\":{\"name\":\"deploy-key\"},
                      \"knownHostsSecretRef\":{\"name\":\"known-hosts\"},\"hosts\":[\"github.com\"],\"ports\":[22]},
                     {\"kind\":\"signingKey\",\"secretRef\":{\"name\":\"signing\"},\"namespaces\":[\"git\"]}]}")))
    (is (equal "Gr8Run" (gethash "kind" stored)))
    (is (equal "agents" (gethash "namespace" (gethash "metadata" stored))))))

(test gr8run-holds-no-secret-and-nothing-for-the-host
  (dolist (bad '(;; Where gr8 reads a value on a laptop; a Gr8Run names a Secret instead.
                 "{\"credentials\":[{\"from\":\"env:TOKEN\",\"hosts\":[\"x.example\"]}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"keyFrom\":\"file:k\",\"kind\":\"clientCertificate\",\"hosts\":[\"x.example\"]}]}"
                 "{\"credentials\":[{\"hosts\":[\"x.example\"]}]}"
                 "{\"credentials\":[{\"secretRef\":{},\"hosts\":[\"x.example\"]}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"Bad_Name\"},\"hosts\":[\"x.example\"]}]}"
                 ;; What runs on the host around a laptop run.
                 "{\"run\":{\"before\":\"make\"}}"
                 "{\"desktop\":{\"display\":true}}"
                 "{\"resources\":{\"cpu\":\"2\"}}"
                 "{\"novel\":1}"))
    (signals gr8s.model:kubernetes-error (normalize-gr8run bad))))

(test gr8run-refuses-what-gr8-would-not-run
  (dolist (bad '("{\"hosts\":[\"https://x.example\"]}"
                 "{\"hosts\":\"x.example\"}"
                 "{\"refuse\":[\"x example\"]}"
                 "{\"home\":{\"readWrite\":[\"/etc\"]}}"
                 "{\"env\":{\"1X\":\"y\"}}"
                 "{\"egress\":{\"tls\":\"Sometimes\"}}"
                 "{\"hide\":[\"/etc/passwd\"]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"}}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"header\":\"bad header\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"template\":\"Bearer\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"env\":\"1X\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"prefix\":\"a-b\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"ttl\":\"soon\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"methods\":[\"post\"]}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"kind\":\"password\"}]}"
                 "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"kind\":\"sshKey\",\"ports\":[0]}]}"))
    (signals gr8s.model:kubernetes-error (normalize-gr8run bad))))

(test gr8run-names-its-pod-and-command
  (finishes (normalize-gr8run "{}"))
  (signals gr8s.model:kubernetes-error (normalize-gr8run "{}" :pod "null"))
  (signals gr8s.model:kubernetes-error (normalize-gr8run "{}" :pod "\"Not_A_Pod\""))
  (signals gr8s.model:kubernetes-error (normalize-gr8run "{}" :command "\"/usr/bin/claude\""))
  (signals gr8s.model:kubernetes-error (normalize-gr8run "{}" :command "\"\"")))

(test gr8run-errors-name-the-field
  (handler-case (progn (normalize-gr8run "{\"credentials\":[{\"from\":\"env:T\",\"hosts\":[\"x.example\"]}]}")
                       (fail "accepted from:"))
    (gr8s.model:kubernetes-error (e)
      (is (search "spec.policy.credentials[0]" (gr8s.model:kubernetes-error-message e)))
      (is (search "secretRef" (gr8s.model:kubernetes-error-message e)))))
  (handler-case (progn (normalize-gr8run "{\"home\":{\"readWrite\":[\"/etc\"]}}") (fail "accepted /etc"))
    (gr8s.model:kubernetes-error (e)
      (is (search "Gr8Run spec.policy" (gr8s.model:kubernetes-error-message e))))))

(test gr8run-credentials-take-only-their-kinds-fields
  ;; As gr8's ParsePolicy has it (multigr8-1uy.9): a token's stand-in fields mean
  ;; nothing on a handshake credential, a handshake's on a token, and a signing key
  ;; is for no host.
  (flet ((refused (kind field value)
           (let ((credential (format nil "{~@[\"kind\":\"~A\",~]\"secretRef\":{\"name\":\"k\",\"key\":\"k\"},~
                                          ~:[\"hosts\":[\"x.example\"],~;~]\"~A\":~A}"
                                     kind (equal kind "signingKey") field value)))
             (handler-case (progn (normalize-gr8run (format nil "{\"credentials\":[~A]}" credential)) nil)
               (gr8s.model:kubernetes-error (e)
                 (search field (gr8s.model:kubernetes-error-message e)))))))
    (let ((token-fields '(("env" "\"T\"") ("prefix" "\"gr8\"") ("ttl" "\"30m\"") ("header" "\"X-Key\"")
                          ("template" "\"Bearer {{ .Token }}\"") ("paths" "[\"/v1\"]") ("methods" "[\"GET\"]")))
          (handshake-fields '(("keySecretRef" "{\"name\":\"k\",\"key\":\"c\"}")
                              ("knownHostsSecretRef" "{\"name\":\"k\",\"key\":\"h\"}")
                              ("user" "\"git\"") ("ports" "[22]")))
          (namespaces '("namespaces" "[\"git\"]")))
      (dolist (kind '("clientCertificate" "sshKey" "signingKey"))
        (dolist (field token-fields)
          (is (refused kind (first field) (second field)) "~A took ~A" kind (first field))))
      (dolist (field (cons namespaces handshake-fields))
        (is (refused nil (first field) (second field)) "a token took ~A" (first field)))
      (dolist (kind '("clientCertificate" "sshKey"))
        (is (refused kind (first namespaces) (second namespaces)) "~A took namespaces" kind))
      (dolist (field handshake-fields)
        (is (refused "signingKey" (first field) (second field)) "a signingKey took ~A" (first field)))
      (is (refused "signingKey" "hosts" "[\"x.example\"]") "a signingKey took hosts")
      (dolist (field '(("knownHostsSecretRef" "{\"name\":\"k\",\"key\":\"h\"}") ("user" "\"git\"") ("ports" "[22]")))
        (is (refused "clientCertificate" (first field) (second field)) "a clientCertificate took ~A" (first field)))
      (is (refused "sshKey" "keySecretRef" "{\"name\":\"k\",\"key\":\"c\"}") "an sshKey took keySecretRef")
      ;; And what each does take still passes.
      (is (not (refused "sshKey" "user" "\"git\"")))
      (is (not (refused nil "header" "\"X-Key\"")))
      (is (not (refused "clientCertificate" "keySecretRef" "{\"name\":\"k\",\"key\":\"c\"}"))))))

;;; What gr8s builds from a Gr8Run (multigr8-1uy.2): the objects gr8's client
;;; builds for the same policy (internal/client allow.go and runpolicy.go in
;;; github.com/atgreen/gr8), named for the run and gone with it.

(defun gr8run-store-get (store resource name)
  (ignore-errors (gr8s.resources::get-core-resource store resource nil name)))

(test gr8run-builds-what-gr8-builds-and-takes-it-away
  (with-temporary-store (store directory)
    (values directory)
    (gr8s.resources::create-core-resource
     store "namespaces" (com.inuoe.jzon:parse "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"agents\"}}") nil)
    (gr8s.resources::create-core-resource
     store "gr8runs"
     (gr8run-object "{\"hosts\":[\"api.anthropic.com\",\"*.github.com\"],
                      \"egress\":{\"tls\":\"Terminate\",\"passthroughHosts\":[\"pinned.example\"]}}")
     "agents")
    (gr8s.server::reconcile-gr8runs store)
    (let ((policy (gr8run-store-get store "clusternetworkpolicies" "gr8run.agents.s-x"))
          (profile (gr8run-store-get store "sandboxprofiles" "gr8run.agents.s-x")))
      ;; gr8's AllowPolicy: Admin tier at 10, for this Pod of this namespace alone.
      (is (equal (com.inuoe.jzon:stringify
                  (com.inuoe.jzon:parse
                   "{\"tier\":\"Admin\",\"priority\":10,
                     \"subject\":{\"pods\":{\"namespaceSelector\":{\"matchLabels\":{\"kubernetes.io/metadata.name\":\"agents\"}},
                                            \"podSelector\":{\"matchLabels\":{\"gr8s.io/gr8-run\":\"s-x\"}}}},
                     \"egress\":[{\"name\":\"gr8-allow\",\"action\":\"Accept\",
                                  \"to\":[{\"domainNames\":[\"api.anthropic.com\",\"*.github.com\"]}]}]}"))
                 (com.inuoe.jzon:stringify (gethash "spec" policy))))
      ;; gr8's RunSandboxProfile: the policy's egress, for this run's command alone.
      (let ((spec (gethash "spec" profile)))
        (is (equalp #("claude") (gethash "commands" spec)))
        (is (equal "s-x" (gethash "run" spec)))
        (is (equal "pinned.example" (aref (gethash "passthroughHosts" (gethash "egress" spec)) 0)))
        (is (equal "agents" (gethash "kubernetes.io/metadata.name"
                                     (gethash "matchLabels" (gethash "namespaceSelector" spec))))))
      ;; Its status says what it built.
      (let ((status (gethash "status" (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-x"))))
        (is (equalp '("ClusterNetworkPolicy" "SandboxProfile")
                    (sort (map 'list (lambda (o) (gethash "kind" o)) (gethash "built" status)) #'string<)))))
    ;; A change to the policy changes what was built.
    (gr8s.resources::update-core-resource
     store "gr8runs" "agents" "s-x"
     (lambda (current)
       (setf (gethash "hosts" (gethash "policy" (gethash "spec" current))) (vector "pypi.org"))
       current))
    (gr8s.server::reconcile-gr8runs store)
    (let* ((policy (gr8run-store-get store "clusternetworkpolicies" "gr8run.agents.s-x"))
           (rule (aref (gethash "egress" (gethash "spec" policy)) 0)))
      (is (equalp #("pypi.org") (gethash "domainNames" (aref (gethash "to" rule) 0)))))
    ;; The run gone, so is all of it.
    (gr8s.resources::delete-core-resource store "gr8runs" "agents" "s-x")
    (gr8s.server::reconcile-gr8runs store)
    (is (null (gr8run-store-get store "clusternetworkpolicies" "gr8run.agents.s-x")))
    (is (null (gr8run-store-get store "sandboxprofiles" "gr8run.agents.s-x")))))

(test gr8run-builds-only-what-its-policy-asks-for
  (with-temporary-store (store directory)
    (values directory)
    (gr8s.resources::create-core-resource
     store "namespaces" (com.inuoe.jzon:parse "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"agents\"}}") nil)
    (gr8s.resources::create-core-resource store "gr8runs" (gr8run-object "{}") "agents")
    (gr8s.server::reconcile-gr8runs store)
    (is (null (gr8run-store-get store "clusternetworkpolicies" "gr8run.agents.s-x")))
    (is (null (gr8run-store-get store "sandboxprofiles" "gr8run.agents.s-x")))
    (is (zerop (length (gethash "built" (gethash "status" (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-x"))
                                #()))))))

;;; A Gr8Run's credentials (multigr8-1uy.3): gr8s copies each value from the Secret
;;; the Gr8Run names into one of its own, mints the stand-in the sandbox holds, and
;;; builds the SecurityProfile rule gr8's RunSecurityProfile builds. The value never
;;; reaches the Gr8Run; the stand-in does, for whoever makes the Pod.

(defun gr8run-secret (store name data)
  (gr8s.resources::create-core-resource
   store "secrets"
   (com.inuoe.jzon:parse
    (format nil "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"metadata\":{\"name\":~S},\"data\":{~{~S:~S~^,~}}}"
            name (loop for (key value) on data by #'cddr
                       append (list key (cl-base64:string-to-base64-string value)))))
   "agents"))

(defun gr8run-secret-value (store name key)
  (let ((secret (ignore-errors (gr8s.resources::get-core-resource store "secrets" "agents" name))))
    (and secret (cl-base64:base64-string-to-string (gethash key (gethash "data" secret))))))

(defmacro with-gr8run-namespace ((store) &body body)
  `(with-temporary-store (,store directory)
     (values directory)
     (gr8s.resources::create-core-resource
      ,store "namespaces"
      (com.inuoe.jzon:parse "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":\"agents\"}}") nil)
     ,@body))

;;; A run that reaches more hosts than one domainNames peer holds (podster-7if2): a
;;; multigr8 session with 31 approved hosts couldn't be built, and retried forever.
(test gr8run-reaches-more-hosts-than-one-peer-holds
  (with-gr8run-namespace (store)
    (let ((hosts (loop for i from 1 to 31 collect (format nil "h~D.example" i))))
      (gr8s.resources::create-core-resource
       store "gr8runs" (gr8run-object (format nil "{\"hosts\":[~{~S~^,~}]}" hosts)) "agents")
      (gr8s.server::reconcile-gr8runs store)
      (let* ((policy (gr8run-store-get store "clusternetworkpolicies" "gr8run.agents.s-x"))
             (peers (and policy (gethash "to" (aref (gethash "egress" (gethash "spec" policy)) 0)))))
        (is (not (null policy)) "the policy is built")
        (is (equal '(25 6) (map 'list (lambda (peer) (length (gethash "domainNames" peer))) peers)))
        (is (equal hosts (loop for peer across peers append (coerce (gethash "domainNames" peer) 'list))))))))

(test gr8run-lists-at-most-600-hosts
  (flet ((hosts (n) (format nil "{\"hosts\":[~{\"h~D.example\"~^,~}]}" (loop for i from 1 to n collect i))))
    (is (normalize-gr8run (hosts 600)))
    (signals gr8s.model:kubernetes-error (normalize-gr8run (hosts 601)))))

;;; readPaths: where a token goes only to read (multigr8: gh auth status reads GET
;;; /user, but the token mustn't change the account).
(test gr8run-read-paths-are-a-second-match-for-get-and-head
  (with-gr8run-namespace (store)
    (gr8run-secret store "github" '("token" "ghp_real"))
    (gr8s.resources::create-core-resource
     store "gr8runs"
     (gr8run-object "{\"credentials\":[
        {\"secretRef\":{\"name\":\"github\"},\"hosts\":[\"api.github.com\"],\"env\":\"GH_TOKEN\",
         \"paths\":[\"/repos/a/b/\"],\"readPaths\":[\"=/user\"]}]}")
     "agents")
    (gr8s.server::reconcile-gr8runs store)
    (let* ((profile (gr8s.resources::get-core-resource store "securityprofiles" "agents" "gr8run-s-x"))
           (matches (gethash "match" (aref (gethash "rules" (gethash "spec" profile)) 0))))
      (is (= 2 (length matches)))
      (is (null (gethash "methods" (aref matches 0))) "its paths, any method")
      (is (equal (com.inuoe.jzon:stringify
                  (com.inuoe.jzon:parse
                   "{\"domains\":[\"api.github.com\"],\"schemes\":[\"https\"],\"methods\":[\"GET\",\"HEAD\"],
                     \"paths\":[{\"type\":\"Exact\",\"value\":\"/user\"}]}"))
                 (com.inuoe.jzon:stringify (aref matches 1))))))
  (signals gr8s.model:kubernetes-error
    (normalize-gr8run "{\"credentials\":[{\"secretRef\":{\"name\":\"s\"},\"hosts\":[\"x.example\"],\"readPaths\":[\"\"]}]}")))

(test gr8run-credentials-become-stand-ins
  (with-gr8run-namespace (store)
    (gr8run-secret store "anthropic" '("token" "sk-real-value"))
    (gr8run-secret store "signing" '("ssh-privatekey" "PRIVATE SIGNING KEY"))
    (gr8s.resources::create-core-resource
     store "gr8runs"
     (gr8run-object "{\"credentials\":[
        {\"secretRef\":{\"name\":\"anthropic\"},\"hosts\":[\"api.anthropic.com\"],\"header\":\"x-api-key\",
         \"template\":\"{{ .Token }}\",\"env\":\"ANTHROPIC_API_KEY\",\"prefix\":\"sk_\",\"ttl\":\"30m\",
         \"paths\":[\"/v1/\",\"=/health\"],\"methods\":[\"POST\"]},
        {\"kind\":\"signingKey\",\"secretRef\":{\"name\":\"signing\"},\"namespaces\":[\"git\"]}]}")
     "agents")
    (gr8s.server::reconcile-gr8runs store)
    ;; The value, copied into a Secret of gr8s's, with its stand-in and expiry.
    (is (equal "sk-real-value" (gr8run-secret-value store "gr8run-s-x-credential-0" "token")))
    (is (equal "PRIVATE SIGNING KEY" (gr8run-secret-value store "gr8run-s-x-credential-1" "ssh-privatekey")))
    (let* ((secret (gr8s.resources::get-core-resource store "secrets" "agents" "gr8run-s-x-credential-0"))
           (annotations (gethash "annotations" (gethash "metadata" secret)))
           (stand-in (gethash "gr8s.io/stand-in" annotations)))
      (is (cl-ppcre:scan "^sk_gr8_[0-9a-f]{32}$" stand-in))
      (is (gethash "gr8s.io/stand-in-expires" annotations))
      (is (equal "Gr8Run" (gethash "kind" (aref (gethash "ownerReferences" (gethash "metadata" secret)) 0))))
      ;; The stand-in, not the value, is the Gr8Run's to tell.
      (let* ((gr8run (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-x"))
             (credential (aref (gethash "credentials" (gethash "status" gr8run)) 0))
             (text (com.inuoe.jzon:stringify gr8run)))
        (is (equal "ANTHROPIC_API_KEY" (gethash "env" credential)))
        (is (equal stand-in (gethash "standIn" credential)))
        (is (null (search "sk-real-value" text)))
        (is (null (search (cl-base64:string-to-base64-string "sk-real-value") text))))
      ;; The same stand-in on every pass; a changed value is copied under it.
      (gr8s.resources::update-core-resource
       store "secrets" "agents" "anthropic"
       (lambda (current)
         (setf (gethash "token" (gethash "data" current)) (cl-base64:string-to-base64-string "sk-rotated"))
         current))
      (gr8s.server::reconcile-gr8runs store)
      (is (equal "sk-rotated" (gr8run-secret-value store "gr8run-s-x-credential-0" "token")))
      (is (equal stand-in (gethash "gr8s.io/stand-in"
                                   (gethash "annotations"
                                            (gethash "metadata"
                                                     (gr8s.resources::get-core-resource
                                                      store "secrets" "agents" "gr8run-s-x-credential-0")))))))
    ;; gr8's RunSecurityProfile rules, for this run's Pod alone.
    (let* ((profile (gr8s.resources::get-core-resource store "securityprofiles" "agents" "gr8run-s-x"))
           (spec (gethash "spec" profile))
           (rules (gethash "rules" spec)))
      (is (equal "s-x" (gethash "gr8s.io/gr8-run" (gethash "matchLabels" (gethash "selector" spec)))))
      (is (equal (com.inuoe.jzon:stringify
                  (com.inuoe.jzon:parse
                   "{\"name\":\"credential-0\",
                     \"match\":[{\"domains\":[\"api.anthropic.com\"],\"schemes\":[\"https\"],
                                 \"paths\":[{\"type\":\"Prefix\",\"value\":\"/v1/\"},{\"type\":\"Exact\",\"value\":\"/health\"}],
                                 \"methods\":[\"POST\"]}],
                     \"actions\":{\"tokenTransformation\":{\"type\":\"ApiKey\",\"failStrategy\":\"Block\",
                       \"credentialRef\":{\"secret\":{\"name\":\"gr8run-s-x-credential-0\",\"key\":\"token\"}},
                       \"apiKey\":{\"targetHeaders\":{\"names\":[\"x-api-key\"]},\"value\":{\"template\":\"{{ .Token }}\"}}}}}"))
                 (com.inuoe.jzon:stringify (aref rules 0))))
      (is (equal (com.inuoe.jzon:stringify
                  (com.inuoe.jzon:parse
                   "{\"name\":\"credential-1\",
                     \"actions\":{\"tokenTransformation\":{\"type\":\"SigningKey\",\"failStrategy\":\"Block\",
                       \"credentialRef\":{\"secret\":{\"name\":\"gr8run-s-x-credential-1\"}},
                       \"signingKey\":{\"namespaces\":[\"git\"]}}}}"))
                 (com.inuoe.jzon:stringify (aref rules 1)))))
    ;; No credentials, none of it.
    (gr8s.resources::update-core-resource
     store "gr8runs" "agents" "s-x"
     (lambda (current) (remhash "credentials" (gethash "policy" (gethash "spec" current))) current))
    (gr8s.server::reconcile-gr8runs store)
    (is (null (gr8run-secret-value store "gr8run-s-x-credential-0" "token")))
    (is (null (ignore-errors (gr8s.resources::get-core-resource store "securityprofiles" "agents" "gr8run-s-x"))))))

(test gr8run-ssh-keys-and-certificates-keep-gr8s-shape
  (with-gr8run-namespace (store)
    (gr8run-secret store "deploy" '("ssh-privatekey" "SSH KEY"))
    (gr8run-secret store "known" '("known_hosts" "github.com ssh-ed25519 AAAA"))
    (gr8run-secret store "client" '("tls.crt" "CERT" "tls.key" "KEY"))
    (gr8s.resources::create-core-resource
     store "gr8runs"
     (gr8run-object "{\"credentials\":[
        {\"kind\":\"sshKey\",\"secretRef\":{\"name\":\"deploy\"},\"knownHostsSecretRef\":{\"name\":\"known\"},
         \"hosts\":[\"github.com\"],\"user\":\"git\",\"ports\":[22]},
        {\"kind\":\"clientCertificate\",\"secretRef\":{\"name\":\"client\"},\"hosts\":[\"mtls.example\"]}]}")
     "agents")
    (gr8s.server::reconcile-gr8runs store)
    (is (equal "SSH KEY" (gr8run-secret-value store "gr8run-s-x-credential-0" "ssh-privatekey")))
    (is (equal "github.com ssh-ed25519 AAAA" (gr8run-secret-value store "gr8run-s-x-credential-0" "known_hosts")))
    (is (equal "CERT" (gr8run-secret-value store "gr8run-s-x-credential-1" "tls.crt")))
    (is (equal "KEY" (gr8run-secret-value store "gr8run-s-x-credential-1" "tls.key")))
    ;; Neither carries a stand-in: the sandbox gets nothing for them.
    (is (null (gethash "gr8s.io/stand-in"
                       (gethash "annotations" (gethash "metadata" (gr8s.resources::get-core-resource
                                                                   store "secrets" "agents" "gr8run-s-x-credential-0"))
                                (make-hash-table)))))
    (let ((rules (gethash "rules" (gethash "spec" (gr8s.resources::get-core-resource
                                                   store "securityprofiles" "agents" "gr8run-s-x")))))
      (is (equal (com.inuoe.jzon:stringify
                  (com.inuoe.jzon:parse
                   "{\"name\":\"credential-0\",\"match\":[{\"domains\":[\"github.com\"]}],
                     \"actions\":{\"tokenTransformation\":{\"type\":\"SSHKey\",\"failStrategy\":\"Block\",
                       \"credentialRef\":{\"secret\":{\"name\":\"gr8run-s-x-credential-0\"}},
                       \"sshKey\":{\"user\":\"git\",\"ports\":[22]}}}}"))
                 (com.inuoe.jzon:stringify (aref rules 0))))
      (is (equal "ClientCertificate"
                 (gethash "type" (gethash "tokenTransformation" (gethash "actions" (aref rules 1)))))))))

(test gr8run-a-missing-secret-is-said-not-guessed
  (with-gr8run-namespace (store)
    (gr8s.resources::create-core-resource
     store "gr8runs"
     (gr8run-object "{\"credentials\":[{\"secretRef\":{\"name\":\"absent\"},\"hosts\":[\"x.example\"]}]}")
     "agents")
    (gr8s.server::reconcile-gr8runs store)
    (is (null (gr8run-secret-value store "gr8run-s-x-credential-0" "token")))
    (let ((refused (gethash "refused" (gethash "status" (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-x")))))
      (is (and (vectorp refused) (plusp (length refused))))
      (is (search "absent" (aref refused 0))))))

(test gr8run-gone-takes-its-credentials
  (let ((gr8s.server::*gr8run-namespaces* '()))
    (with-gr8run-namespace (store)
      (gr8run-secret store "anthropic" '("token" "sk-real-value"))
      (gr8s.resources::create-core-resource
       store "gr8runs"
       (gr8run-object "{\"credentials\":[{\"secretRef\":{\"name\":\"anthropic\"},\"hosts\":[\"api.anthropic.com\"]}]}")
       "agents")
      (gr8s.server::reconcile-gr8runs store)
      (is (equal "sk-real-value" (gr8run-secret-value store "gr8run-s-x-credential-0" "token")))
      (gr8s.resources::delete-core-resource store "gr8runs" "agents" "s-x")
      (gr8s.server::reconcile-gr8runs store)
      (is (null (gr8run-secret-value store "gr8run-s-x-credential-0" "token")))
      (is (null (ignore-errors (gr8s.resources::get-core-resource store "securityprofiles" "agents" "gr8run-s-x"))))
      ;; The source Secret is the creator's, untouched.
      (is (equal "sk-real-value" (gr8run-secret-value store "anthropic" "token"))))))

;;; Stored logins (multigr8-1uy.15): a credential may be a tool's OAuth login, kept in a
;;; Secret of the namespace as gr8 --login keeps one (accessToken, refreshToken,
;;; expiresAt). gr8s injects its access token and handles its refresh against that one
;;; Secret, as gr8 --login does, so every run naming it shares one login whose refresh
;;; token rotates in one place.

(test gr8run-a-login-names-its-secret-and-nothing-else
  (let ((stored (normalize-gr8run "{\"credentials\":[{\"login\":\"claude\",\"secretRef\":{\"name\":\"login-claude\"}},
                                                     {\"login\":\"codex\",\"secretRef\":{\"name\":\"login-codex\"}}]}")))
    (is (equal "Gr8Run" (gethash "kind" stored))))
  (dolist (bad '(;; A login gr8 doesn't know.
                 "{\"credentials\":[{\"login\":\"acme\",\"secretRef\":{\"name\":\"login-acme\"}}]}"
                 ;; Its hosts, header and refresh are the login's: a token's fields mean nothing.
                 "{\"credentials\":[{\"login\":\"claude\",\"secretRef\":{\"name\":\"l\"},\"hosts\":[\"x.example\"]}]}"
                 "{\"credentials\":[{\"login\":\"claude\",\"secretRef\":{\"name\":\"l\"},\"env\":\"TOKEN\"}]}"
                 "{\"credentials\":[{\"login\":\"claude\",\"secretRef\":{\"name\":\"l\"},\"kind\":\"sshKey\"}]}"
                 ;; The login's Secret has its own keys.
                 "{\"credentials\":[{\"login\":\"claude\",\"secretRef\":{\"name\":\"l\",\"key\":\"token\"}}]}"
                 "{\"credentials\":[{\"login\":\"claude\"}]}"))
    (signals gr8s.model:kubernetes-error (normalize-gr8run bad))))

(test gr8run-a-login-is-injected-and-refreshed-from-its-own-secret
  (let ((gr8s.server::*gr8run-namespaces* '()))
    (with-gr8run-namespace (store)
      (gr8run-secret store "login-claude" '("accessToken" "sk-ant-oat01-real" "refreshToken" "sk-ant-ort01-real"
                                            "expiresAt" "1800000000000"))
      (gr8s.resources::create-core-resource
       store "gr8runs"
       (gr8run-object "{\"credentials\":[{\"login\":\"claude\",\"secretRef\":{\"name\":\"login-claude\"}}]}")
       "agents")
      (gr8s.server::reconcile-gr8runs store)
      ;; No copy: a refresh must rotate the one login every run shares.
      (is (null (ignore-errors (gr8s.resources::get-core-resource store "secrets" "agents" "gr8run-s-x-credential-0"))))
      ;; gr8 --login's rules, the refresh first, for this run's Pod alone.
      (let* ((profile (gr8s.resources::get-core-resource store "securityprofiles" "agents" "gr8run-s-x"))
             (spec (gethash "spec" profile))
             (rules (gethash "rules" spec)))
        (is (equal "s-x" (gethash "gr8s.io/gr8-run" (gethash "matchLabels" (gethash "selector" spec)))))
        (is (= 2 (length rules)))
        (is (equal (com.inuoe.jzon:stringify
                    (com.inuoe.jzon:parse
                     "{\"name\":\"credential-0-refresh\",
                       \"match\":[{\"domains\":[\"platform.claude.com\"],\"schemes\":[\"https\"],\"methods\":[\"POST\"],
                                   \"paths\":[{\"type\":\"Prefix\",\"value\":\"/v1/oauth/token\"}]}],
                       \"actions\":{\"tokenTransformation\":{\"type\":\"OAuthRefresh\",\"failStrategy\":\"Block\",
                         \"credentialRef\":{\"secret\":{\"name\":\"login-claude\"}}}}}"))
                   (com.inuoe.jzon:stringify (aref rules 0))))
        (is (equal (com.inuoe.jzon:stringify
                    (com.inuoe.jzon:parse
                     "{\"name\":\"credential-0\",
                       \"match\":[{\"domains\":[\"api.anthropic.com\",\"mcp-proxy.anthropic.com\"],\"schemes\":[\"https\"]}],
                       \"actions\":{\"tokenTransformation\":{\"type\":\"ApiKey\",\"failStrategy\":\"Block\",
                         \"credentialRef\":{\"secret\":{\"name\":\"login-claude\",\"key\":\"accessToken\"}},
                         \"apiKey\":{\"targetHeaders\":{\"names\":[\"authorization\"]},
                                     \"value\":{\"template\":\"Bearer {{ .Token }}\"}}}}}"))
                   (com.inuoe.jzon:stringify (aref rules 1)))))
      ;; Its run may reach the login's hosts without listing them, as a gr8 run may.
      (let* ((policy (gr8s.resources::get-core-resource store "clusternetworkpolicies" nil "gr8run.agents.s-x"))
             (hosts (coerce (gethash "domainNames" (aref (gethash "to" (aref (gethash "egress" (gethash "spec" policy)) 0)) 0))
                            'list)))
        (dolist (host '("api.anthropic.com" "mcp-proxy.anthropic.com" "platform.claude.com" "downloads.claude.ai"))
          (is (member host hosts :test #'equal) "the run reaches ~A" host)))
      ;; The status says which login, and never a token.
      (let* ((gr8run (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-x"))
             (credential (aref (gethash "credentials" (gethash "status" gr8run)) 0)))
        (is (equal "claude" (gethash "login" credential)))
        (is (null (search "real" (com.inuoe.jzon:stringify gr8run)))))
      ;; Gone, it takes its rules and leaves the login, which is the namespace's.
      (gr8s.resources::delete-core-resource store "gr8runs" "agents" "s-x")
      (gr8s.server::reconcile-gr8runs store)
      (is (null (ignore-errors (gr8s.resources::get-core-resource store "securityprofiles" "agents" "gr8run-s-x"))))
      (is (equal "sk-ant-oat01-real" (gr8run-secret-value store "login-claude" "accessToken"))))))

(test gr8run-a-missing-login-is-said
  (with-gr8run-namespace (store)
    (gr8s.resources::create-core-resource
     store "gr8runs"
     (gr8run-object "{\"credentials\":[{\"login\":\"claude\",\"secretRef\":{\"name\":\"login-claude\"}}]}")
     "agents")
    (gr8s.server::reconcile-gr8runs store)
    (let ((refused (gethash "refused" (gethash "status" (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-x")))))
      (is (and (vectorp refused) (search "login-claude" (aref refused 0)))))
    (is (null (ignore-errors (gr8s.resources::get-core-resource store "securityprofiles" "agents" "gr8run-s-x"))))))

;;; Acting in a namespace (multigr8-kdw.2): spec.cluster names a namespace and a
;;; ServiceAccount there whose token the run's requests to kubernetes.gr8s.internal
;;; carry, as a gr8 run's do to its own namespace; the Pod never holds it. The
;;; namespace must grant Gr8Runs from the run's namespace, by an annotation only those
;;; who may change it can set, so a Gr8Run can't borrow any account it names.

(defun gr8run-cluster-namespace (store name &key grants)
  (gr8s.resources::create-core-resource
   store "namespaces"
   (com.inuoe.jzon:parse
    (format nil "{\"apiVersion\":\"v1\",\"kind\":\"Namespace\",\"metadata\":{\"name\":~S~@[,\"annotations\":{\"gr8.gr8s.io/gr8runs-from\":~S}~]}}"
            name grants))
   nil)
  (gr8s.resources::create-core-resource
   store "serviceaccounts"
   (com.inuoe.jzon:parse (format nil "{\"apiVersion\":\"v1\",\"kind\":\"ServiceAccount\",\"metadata\":{\"name\":\"agent\",\"namespace\":~S}}" name))
   name))

(defun gr8run-with-cluster (namespace)
  (com.inuoe.jzon:parse
   (format nil "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"Gr8Run\",
                 \"metadata\":{\"name\":\"s-x\",\"namespace\":\"agents\"},
                 \"spec\":{\"pod\":\"s-x\",\"command\":\"claude\",\"policy\":{\"hosts\":[\"github.com\"]},
                           \"cluster\":{\"namespace\":~S,\"serviceAccount\":\"agent\"}}}" namespace)))

(test gr8run-cluster-names-a-namespace-and-an-account
  (is (equal "Gr8Run" (gethash "kind" (gr8s.resources::normalize-core-resource
                                       "gr8runs" (gr8run-with-cluster "mg8-p") "agents" "s-x" nil))))
  (dolist (cluster '("{\"namespace\":\"Bad_Name\",\"serviceAccount\":\"agent\"}"
                     "{\"namespace\":\"mg8-p\"}"
                     "{\"namespace\":\"mg8-p\",\"serviceAccount\":\"agent\",\"token\":\"x\"}"
                     "\"mg8-p\""))
    (signals gr8s.model:kubernetes-error
      (gr8s.resources::normalize-core-resource
       "gr8runs"
       (com.inuoe.jzon:parse
        (format nil "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"Gr8Run\",\"metadata\":{\"name\":\"s-x\",\"namespace\":\"agents\"},
                      \"spec\":{\"pod\":\"s-x\",\"command\":\"claude\",\"policy\":{},\"cluster\":~A}}" cluster))
       "agents" "s-x" nil))))

(test gr8run-acts-as-an-account-its-namespace-grants
  (let ((gr8s.server::*gr8run-namespaces* '()))
    (with-gr8run-namespace (store)
      (gr8run-cluster-namespace store "mg8-p" :grants "other, agents")
      (gr8s.resources::create-core-resource store "gr8runs" (gr8run-with-cluster "mg8-p") "agents")
      (gr8s.server::reconcile-gr8runs store)
      ;; A token for mg8-p's agent, beside the Pod, where the node's proxy looks.
      (let ((secret (gr8s.resources::get-core-resource store "secrets" "agents" "s-x-cluster")))
        (is (plusp (length (gr8run-secret-value store "s-x-cluster" "token"))))
        (is (gethash "ca.crt" (gethash "data" secret)))
        (is (equal "Gr8Run" (gethash "kind" (aref (gethash "ownerReferences" (gethash "metadata" secret)) 0)))))
      ;; Put on the run's requests to the API's name, and on nothing else.
      (let ((rule (find "cluster" (coerce (gethash "rules" (gethash "spec" (gr8s.resources::get-core-resource
                                                                             store "securityprofiles" "agents" "gr8run-s-x")))
                                          'list)
                        :key (lambda (r) (gethash "name" r)) :test #'equal)))
        (is (equalp #("kubernetes.gr8s.internal") (gethash "domains" (aref (gethash "match" rule) 0))))
        (is (equal "s-x-cluster" (gethash "name" (gethash "secret" (gethash "credentialRef" (gethash "tokenTransformation" (gethash "actions" rule))))))))
      ;; It may reach the API's name and the namespace's Pods.
      (let* ((policy (gr8s.resources::get-core-resource store "clusternetworkpolicies" nil "gr8run.agents.s-x"))
             (rules (coerce (gethash "egress" (gethash "spec" policy)) 'list))
             (text (com.inuoe.jzon:stringify policy)))
        (is (search "kubernetes.gr8s.internal" text))
        (is (search "github.com" text))
        (is (some (lambda (rule) (search "\"mg8-p\"" (com.inuoe.jzon:stringify rule))) rules)))
      (let ((status (gethash "status" (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-x"))))
        (is (equal "mg8-p" (gethash "namespace" (gethash "cluster" status))))
        (is (null (gethash "refused" status))))
      ;; Gone, it takes the token with it.
      (gr8s.resources::delete-core-resource store "gr8runs" "agents" "s-x")
      (gr8s.server::reconcile-gr8runs store)
      (is (null (ignore-errors (gr8s.resources::get-core-resource store "secrets" "agents" "s-x-cluster")))))))

(test gr8run-a-kept-namespace-token-doesnt-stop-the-next-pass
  ;; podster-42oa: a token still good for a day was applied as the stored Secret, with
  ;; its resourceVersion, which a create refuses; every later pass failed there, and the
  ;; Gr8Runs after it in the store got no status.
  (let ((gr8s.server::*gr8run-namespaces* '()))
    (with-gr8run-namespace (store)
      (gr8run-cluster-namespace store "mg8-p" :grants "agents")
      (gr8s.resources::create-core-resource store "gr8runs" (gr8run-with-cluster "mg8-p") "agents")
      (gr8s.server::reconcile-gr8runs store)
      (let ((token (gr8run-secret-value store "s-x-cluster" "token")))
        (finishes (gr8s.server::reconcile-gr8runs store))
        ;; Kept, not minted again.
        (is (equal token (gr8run-secret-value store "s-x-cluster" "token"))))
      ;; A run after it in the store is built and told its stand-ins.
      (gr8s.resources::create-core-resource
       store "gr8runs"
       (com.inuoe.jzon:parse "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"Gr8Run\",\"metadata\":{\"name\":\"s-y\"},
                              \"spec\":{\"pod\":\"s-y\",\"command\":\"claude\",\"policy\":{\"hosts\":[\"github.com\"]}}}")
       "agents")
      (finishes (gr8s.server::reconcile-gr8runs store))
      (is (gethash "built" (gethash "status" (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-y")))))))

(test gr8run-one-run-failing-doesnt-stop-the-others
  ;; podster-42oa: each run is built on its own; one that fails is said, and the rest go on.
  (let ((gr8s.server::*gr8run-namespaces* '()))
    (with-gr8run-namespace (store)
      (dolist (name '("s-a" "s-b"))
        (gr8s.resources::create-core-resource
         store "gr8runs"
         (com.inuoe.jzon:parse (format nil "{\"apiVersion\":\"gr8.gr8s.io/v1alpha1\",\"kind\":\"Gr8Run\",\"metadata\":{\"name\":~S},
                                \"spec\":{\"pod\":~S,\"command\":\"claude\",\"policy\":{\"hosts\":[\"github.com\"]}}}" name name))
         "agents"))
      (let ((real (fdefinition 'gr8s.server::gr8run-objects)))
        (unwind-protect
             (progn
               (setf (fdefinition 'gr8s.server::gr8run-objects)
                     (lambda (gr8run &rest args)
                       (if (equal "s-a" (gethash "name" (gethash "metadata" gr8run)))
                           (error "s-a can't be built")
                           (apply real gr8run args))))
               (let ((*error-output* (make-broadcast-stream)))
                 (finishes (gr8s.server::reconcile-gr8runs store))))
          (setf (fdefinition 'gr8s.server::gr8run-objects) real)))
      (is (gethash "built" (gethash "status" (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-b")))))))

(test gr8run-cant-borrow-an-account-not-granted
  (let ((gr8s.server::*gr8run-namespaces* '()))
    (with-gr8run-namespace (store)
      (gr8run-cluster-namespace store "mg8-q")
      (gr8run-cluster-namespace store "mg8-r" :grants "elsewhere")
      (dolist (namespace '("mg8-q" "mg8-r" "mg8-absent"))
        (gr8s.resources::create-core-resource store "gr8runs" (gr8run-with-cluster namespace) "agents")
        (gr8s.server::reconcile-gr8runs store)
        (is (null (ignore-errors (gr8s.resources::get-core-resource store "secrets" "agents" "s-x-cluster")))
            "no token for ~A" namespace)
        (let ((refused (gethash "refused" (gethash "status" (gr8s.resources::get-core-resource store "gr8runs" "agents" "s-x")))))
          (is (and (vectorp refused) (some (lambda (r) (search namespace r)) refused)) "~A is said refused" namespace))
        (is (not (search namespace (com.inuoe.jzon:stringify
                                    (gr8s.resources::get-core-resource store "clusternetworkpolicies" nil "gr8run.agents.s-x"))))
            "nor reachable")
        (gr8s.resources::delete-core-resource store "gr8runs" "agents" "s-x")
        (gr8s.server::reconcile-gr8runs store)))))
