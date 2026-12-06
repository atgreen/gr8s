;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; Node declared features (KEP-5328). A node publishes in status.declaredFeatures the
;;;; features it implements, as its agent says when it connects; an agent too old to say
;;;; declares none. As upstream's nodedeclaredfeatures framework: the scheduler places a
;;;; Pod only on a node that declares every feature the Pod needs, and an update to a bound
;;;; Pod that needs a feature its node doesn't declare is refused.

(in-package #:gr8s.resources)

(defparameter +node-declared-features+ '("InPlacePodLevelResourcesVerticalScaling" "InPlacePodVerticalScalingInitContainers"
                                         "RestartAllContainersOnContainerExits")
  "The features of upstream's registry that a gr8s node of this build implements and declares.
The others, InPlacePodVerticalScalingMemoryBackedVolumes, ExtendWebSocketsToKubelet and the alpha ones,
gr8s doesn't, so its nodes don't declare them.")

(defun pod-spec-containers-list (spec)
  (concatenate 'list (gethash "initContainers" spec #()) (gethash "containers" spec #())))

(defun pod-scheduling-required-features (pod-object)
  "The declared features POD-OBJECT needs of the node it is placed on, as upstream's features
InferForScheduling: RestartAllContainersOnContainerExits for a container restart rule with the
RestartAllContainers action."
  (let ((spec (gethash "spec" pod-object (core-object))))
    (when (some (lambda (container)
                  (some (lambda (rule) (and (hash-table-p rule) (equal "RestartAllContainers" (gethash "action" rule))))
                        (gethash "restartPolicyRules" container #())))
                (pod-spec-containers-list spec))
      (list "RestartAllContainersOnContainerExits"))))

(defun json-different-p (left right)
  (not (core-json-equal-p (if (member left '(nil null)) (core-object) left)
                          (if (member right '(nil null)) (core-object) right))))

(defun pod-update-required-features (old-object new-object)
  "The declared features an update from OLD-OBJECT to NEW-OBJECT needs of the Pod's node, as
upstream's features InferForUpdate: pod-level resources resized, a non-sidecar init container's
resources resized, or a memory-backed emptyDir's sizeLimit changed."
  (let ((old (gethash "spec" old-object (core-object))) (new (gethash "spec" new-object (core-object)))
        (features '()))
    (unless (and (member (gethash "resources" old) '(nil null)) (member (gethash "resources" new) '(nil null)))
      (when (json-different-p (gethash "resources" old) (gethash "resources" new))
        (push "InPlacePodLevelResourcesVerticalScaling" features)))
    (when (loop for before across (gethash "initContainers" old #())
                for index from 0
                for after = (and (< index (length (gethash "initContainers" new #())))
                                 (aref (gethash "initContainers" new) index))
                thereis (and after (not (equal "Always" (gethash "restartPolicy" before)))
                             (json-different-p (gethash "resources" before) (gethash "resources" after))))
      (push "InPlacePodVerticalScalingInitContainers" features))
    (let ((old-volumes (gethash "volumes" old #())) (new-volumes (gethash "volumes" new #())))
      (when (and (= (length old-volumes) (length new-volumes))
                 (loop for before across old-volumes for after across new-volumes
                       thereis (let ((old-dir (gethash "emptyDir" before)) (new-dir (gethash "emptyDir" after)))
                                 (and (equal (gethash "name" before) (gethash "name" after))
                                      (hash-table-p new-dir) (equal "Memory" (gethash "medium" new-dir))
                                      (hash-table-p old-dir)
                                      (gethash "sizeLimit" new-dir) (gethash "sizeLimit" old-dir)
                                      (/= (policy-value (gethash "sizeLimit" new-dir))
                                          (policy-value (gethash "sizeLimit" old-dir)))))))
        (push "InPlacePodVerticalScalingMemoryBackedVolumes" features)))
    (nreverse features)))

(defun node-missing-features (node features)
  "Those of FEATURES NODE doesn't declare, in order."
  (remove-if (lambda (feature) (member feature (gr8s.model::node-record-declared-features node) :test #'equal))
             features))

(defun pod-node-declared-features-match-p (pod node)
  "Whether NODE declares every feature POD needs to be placed there."
  (null (node-missing-features node (pod-scheduling-required-features (pod-to-object pod)))))

(defun refuse-pod-update-beyond-node-features (store old-object new-object)
  "Refuse, as upstream's NodeDeclaredFeatures admission does, an update to a bound Pod that needs
features its node doesn't declare."
  (let* ((node-name (gethash "nodeName" (gethash "spec" new-object (core-object))))
         (features (and (stringp node-name) (plusp (length node-name))
                        (pod-update-required-features old-object new-object))))
    (when features
      (let ((node (with-store-lock (store) (gethash node-name (pod-store-nodes store)))))
        (unless node
          (core-resource-error 403 "Forbidden" "node ~S not found" node-name))
        (let ((missing (node-missing-features node features)))
          (when missing
            (core-resource-error 403 "Forbidden" "pod update requires features ~{~A~^, ~} which are not available on node ~S"
                                 missing node-name)))))))
