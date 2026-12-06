;;;; SPDX-FileCopyrightText: 2026 Anthony Green
;;;; SPDX-License-Identifier: Apache-2.0
;;;;
;;;; Purpose:
;;;; The topology manager's hints and their merging (KEP-693), as the kubelet's
;;;; topologymanager package does it. A hint is a set of NUMA nodes (a mask) and whether
;;;; it is preferred. The CPU, memory and device managers each give, per resource, the
;;;; masks that could serve a request (or no preference at all), preferring the narrowest
;;;; masks that could hold it on an empty node. The policy merges every combination of
;;;; one hint per resource -- ANDing their masks, preferred when all are preferred and
;;;; equal -- and keeps the best: best-effort admits whatever it found, restricted only a
;;;; preferred hint, and single-numa-node only a preferred hint of one NUMA node.

(in-package #:gr8s.kubelet)

(defparameter +topology-manager-policies+ '("none" "best-effort" "restricted" "single-numa-node"))

(defstruct (topology-hint (:constructor make-topology-hint (mask preferred)))
  mask        ; ascending NUMA node IDs, or NIL: no NUMA affinity
  preferred)

(defun numa-mask-value (mask)
  "MASK as upstream's bitmask, an integer with bit N set for NUMA node N."
  (loop for id in mask sum (ash 1 id)))

(defun numa-mask-narrower-p (left right)
  "Whether mask LEFT is narrower than RIGHT: fewer NUMA nodes, or as many with lower IDs."
  (if (= (length left) (length right))
      (< (numa-mask-value left) (numa-mask-value right))
      (< (length left) (length right))))

(defun numa-mask-union (masks)
  (sort (remove-duplicates (copy-list (reduce #'append masks))) #'<))

(defun numa-masks (ids)
  "Every nonempty set of the NUMA nodes IDS, in upstream's IterateBitMasks order: by size,
then lexicographically."
  (let ((ids (sort (remove-duplicates (copy-list ids)) #'<)) (masks '()))
    (loop for size from 1 to (length ids)
          do (labels ((walk (rest chosen)
                        (if (= (length chosen) size)
                            (push (reverse chosen) masks)
                            (loop for tail on rest do (walk (cdr tail) (cons (car tail) chosen))))))
               (walk ids '())))
    (nreverse masks)))

(defun preferred-by-minimum-width (hints minimum)
  "HINTS with those as narrow as MINIMUM marked preferred, as every provider marks them."
  (dolist (hint hints hints)
    (setf (topology-hint-preferred hint) (= (length (topology-hint-mask hint)) minimum))))

(defun capacity-topology-hints (ids request capacity-in available-in &key (fits (constantly t)))
  "The hints a provider gives for REQUEST units over the NUMA nodes IDS: every mask whose
AVAILABLE-IN count serves REQUEST and that FITS, preferred when no narrower mask could
hold REQUEST at full CAPACITY-IN. CAPACITY-IN and AVAILABLE-IN are functions of a mask."
  (let ((minimum (length ids)) (hints '()))
    (dolist (mask (numa-masks ids))
      (when (and (>= (funcall capacity-in mask) request) (< (length mask) minimum))
        (setf minimum (length mask)))
      (when (and (funcall fits mask) (>= (funcall available-in mask) request))
        (push (make-topology-hint mask nil) hints)))
    (preferred-by-minimum-width (nreverse hints) minimum)))

;;; Merging

(defun topology-hint-lists (provider-hints)
  "Each resource's hints from PROVIDER-HINTS, an alist of resource to its hints or :ANY (no
preference), as upstream's filterProvidersHints reads them: no preference is one preferred
hint without affinity, and no possible hint is one unpreferred hint without affinity."
  (loop for (nil . hints) in provider-hints
        collect (cond ((eq hints :any) (list (make-topology-hint nil t)))
                      ((null hints) (list (make-topology-hint nil nil)))
                      (t hints))))

(defun merge-topology-permutation (default permutation)
  "The hint of one hint per resource: their masks ANDed with DEFAULT, preferred when every
hint is and their masks are all the same."
  (let ((preferred t) (first nil) (mask default))
    (dolist (hint permutation)
      (let ((affinity (topology-hint-mask hint)))
        (when affinity
          (if first
              (unless (equal affinity first) (setf preferred nil))
              (setf first affinity))
          (setf mask (intersection mask affinity))))
      (unless (topology-hint-preferred hint) (setf preferred nil)))
    (make-topology-hint (sort (copy-list mask) #'<) preferred)))

(defun best-unpreferred-width (lists)
  "Upstream's maxOfMinAffinityCounts: the widest of each resource's narrowest mask."
  (loop for hints in lists
        for masks = (remove nil (mapcar #'topology-hint-mask hints))
        maximize (if masks (reduce #'min (mapcar #'length masks)) 0)))

(defun better-topology-mask (current candidate)
  "The narrower of hints CURRENT and CANDIDATE, CURRENT when their masks are equal."
  (if (and (not (equal (topology-hint-mask candidate) (topology-hint-mask current)))
           (numa-mask-narrower-p (topology-hint-mask candidate) (topology-hint-mask current)))
      candidate
      current))

(defun compare-topology-hints (current candidate best-width)
  "The better of the best hint so far, CURRENT, and CANDIDATE, as upstream's HintMerger
compares them: any hint with affinity over none, preferred over not, the narrower of two
preferred hints, and of two unpreferred ones the closest to BEST-WIDTH without going over."
  (let ((width (length (topology-hint-mask candidate))))
    (cond ((zerop width) current)
          ((null current) candidate)
          ((and (not (topology-hint-preferred current)) (topology-hint-preferred candidate)) candidate)
          ((and (topology-hint-preferred current) (not (topology-hint-preferred candidate))) current)
          ((topology-hint-preferred current) (better-topology-mask current candidate))
          (t
           (let ((current-width (length (topology-hint-mask current))))
             (cond ((> current-width best-width) (better-topology-mask current candidate))
                   ((= current-width best-width)
                    (if (/= width best-width) current (better-topology-mask current candidate)))
                   ((> width best-width) current)
                   ((= width best-width) candidate)
                   ((> width current-width) candidate)
                   ((< width current-width) current)
                   (t (better-topology-mask current candidate))))))))

(defun merge-topology-hint-lists (ids lists)
  "The best merged hint over every combination of one hint from each of LISTS, or the
unpreferred hint of all of IDS when no combination leaves any NUMA node."
  (let ((default (sort (copy-list ids) #'<)) (best nil) (best-width (best-unpreferred-width lists)))
    (labels ((walk (rest chosen)
               (if (null rest)
                   (setf best (compare-topology-hints
                               best (merge-topology-permutation default (reverse chosen)) best-width))
                   (dolist (hint (first rest)) (walk (rest rest) (cons hint chosen))))))
      (walk lists '()))
    (or best (make-topology-hint default nil))))

(defun merge-topology-hints (policy ids provider-hints)
  "(values hint admit) for POLICY over the NUMA nodes IDS and PROVIDER-HINTS, an alist of each
resource to its hints or :ANY, as upstream's policies Merge."
  (let ((lists (topology-hint-lists provider-hints)))
    (cond
      ((equal policy "none") (values (make-topology-hint nil t) t))
      ((equal policy "best-effort") (values (merge-topology-hint-lists ids lists) t))
      ((equal policy "restricted")
       (let ((hint (merge-topology-hint-lists ids lists)))
         (values hint (topology-hint-preferred hint))))
      ((equal policy "single-numa-node")
       (let ((hint (merge-topology-hint-lists
                    ids (mapcar (lambda (hints)
                                  (remove-if-not (lambda (hint)
                                                   (and (topology-hint-preferred hint)
                                                        (<= (length (topology-hint-mask hint)) 1)))
                                                 hints))
                                lists))))
         (when (equal (topology-hint-mask hint) (sort (copy-list ids) #'<))
           (setf hint (make-topology-hint nil (topology-hint-preferred hint))))
         (values hint (topology-hint-preferred hint))))
      (t (error "Unsupported topology manager policy ~A" policy)))))
