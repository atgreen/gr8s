;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; `--provider-id=auto': the machine's spec.providerID, from its cloud's
;;;; instance metadata service.
;;;;
;;;; The ID must be exactly the one the cluster's Cluster API infrastructure
;;;; provider gives the machine's Machine, or the two are never matched. The
;;;; formats, from those providers' sources: CAPA `aws:///ZONE/INSTANCE-ID'
;;;; (GenerateProviderID), CAPG `gce://PROJECT/ZONE/NAME', and CAPZ `azure://'
;;;; followed by the VM's resource ID, itself starting with a slash. All three
;;;; services answer at 169.254.169.254, so no DNS is involved; each is told apart
;;;; by the request it accepts (AWS IMDSv2's token PUT, Azure's Metadata header,
;;;; GCE's Metadata-Flavor header echoed back). Work item C6 in
;;;; docs/design-cloud-node-provisioning.md.

(in-package #:gr8s.agent)

(defparameter +instance-metadata-host+ "169.254.169.254")

(defun instance-metadata-fetch (method path headers)
  "Ask the instance metadata service for PATH. Returns the body as a string, the
   HTTP status and the response headers (an alist), or NIL when nothing answers."
  ;; A deadline bounds the whole exchange: a connect timeout alone doesn't stop a
  ;; read from a service that accepted and went quiet.
  (handler-case
      (sb-sys:with-deadline (:seconds 3)
        (multiple-value-bind (body status response-headers)
            (drakma:http-request (format nil "http://~A~A" +instance-metadata-host+ path)
                                 :method method :additional-headers headers
                                 :connection-timeout 2 :force-binary t :redirect nil)
          (values (and body (babel:octets-to-string body :encoding :utf-8 :errorp nil))
                  status response-headers)))
    ((or error sb-sys:deadline-timeout) () nil)))

(defun metadata-text (fetch method path headers)
  "The trimmed body FETCH returns for a 200 answer to PATH, or NIL."
  (multiple-value-bind (body status) (funcall fetch method path headers)
    (and (eql 200 status) (stringp body)
         (let ((text (string-trim '(#\Space #\Tab #\Return #\Newline) body)))
           (and (plusp (length text)) text)))))

(defun aws-provider-id (fetch)
  "aws:///ZONE/INSTANCE-ID from EC2's IMDSv2, or NIL when it doesn't answer."
  (let ((token (metadata-text fetch :put "/latest/api/token"
                              '(("X-aws-ec2-metadata-token-ttl-seconds" . "60")))))
    (when token
      (let* ((headers (list (cons "X-aws-ec2-metadata-token" token)))
             (zone (metadata-text fetch :get "/latest/meta-data/placement/availability-zone" headers))
             (instance (metadata-text fetch :get "/latest/meta-data/instance-id" headers)))
        (and zone instance (format nil "aws:///~A/~A" zone instance))))))

(defun azure-provider-id (fetch)
  "azure://RESOURCE-ID from Azure's instance metadata, or NIL when it doesn't answer."
  (let ((text (metadata-text fetch :get "/metadata/instance/compute?api-version=2021-02-01"
                             '(("Metadata" . "true")))))
    (when text
      (let* ((compute (ignore-errors (com.inuoe.jzon:parse text)))
             (resource-id (and (hash-table-p compute) (gethash "resourceId" compute))))
        (and (stringp resource-id) (uiop:string-prefix-p "/" resource-id)
             (concatenate 'string "azure://" resource-id))))))

(defun gce-provider-id (fetch)
  "gce://PROJECT/ZONE/NAME from GCE's metadata server, or NIL when it doesn't answer.
   The zone is reported as projects/NUMBER/zones/ZONE; only its last part is kept."
  (flet ((metadata (path)
           (multiple-value-bind (body status headers)
               (funcall fetch :get path '(("Metadata-Flavor" . "Google")))
             (and (eql 200 status) (stringp body)
                  ;; Only GCE's server echoes the header back.
                  (equal "Google" (cdr (assoc :metadata-flavor headers)))
                  (string-trim '(#\Space #\Tab #\Return #\Newline) body)))))
    (let ((project (metadata "/computeMetadata/v1/project/project-id"))
          (zone (metadata "/computeMetadata/v1/instance/zone"))
          (name (metadata "/computeMetadata/v1/instance/name")))
      (when (and (plusp (length project)) (plusp (length zone)) (plusp (length name)))
        (format nil "gce://~A/~A/~A" project
                (subseq zone (1+ (or (position #\/ zone :from-end t) -1)))
                name)))))

(defun provider-id-from-instance-metadata (&key (fetch #'instance-metadata-fetch)
                                                (attempts 15) (delay 2))
  "The machine's provider ID from whichever cloud's metadata service answers: AWS,
   Azure, then GCE. Retries ATTEMPTS times DELAY seconds apart, since the service
   can come up after the agent on a fresh boot. Signals when none answers: a Node
   registered without the ID its Machine has is never matched to it."
  (loop repeat attempts
        for first = t then nil
        do (unless first (sleep delay))
           (let ((id (or (aws-provider-id fetch) (azure-provider-id fetch) (gce-provider-id fetch))))
             (when id (return-from provider-id-from-instance-metadata id))))
  (error "--provider-id auto: no AWS, Azure or GCE instance metadata service answered at ~A"
         +instance-metadata-host+))
