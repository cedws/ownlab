/-!
# Images that nothing uses any more

`ImageStore::gc` in `ownlab-image/src/gc.rs`.

Images are files that were last used some time ago. References and base images are kept
under a hash of their name, which is taken to be the name here.
-/

namespace Ownlab.Images

/-- What was pulled for a reference: its image, and how long ago. -/
structure Ref where
  name : String
  digest : String
  age : Nat
  deriving DecidableEq, Repr

/-- A container image or a VM's base image, and how long ago it was last used. -/
structure Image where
  id : String
  age : Nat
  deriving DecidableEq, Repr

structure Store where
  refs : List Ref
  images : List Image
  bases : List Image

/-- What a VM's disk says about the image it was made from. -/
inductive Disk
  | unreadable
  /-- The directory that the image was in then, and its file. -/
  | on (dir file : String)
  deriving DecidableEq, Repr

/-- What workloads name, instances and snapshots run, and VMs' disks. -/
structure Used where
  names : List String
  digests : List String
  disks : List Disk

def refStays (u : Used) (max : Nat) (r : Ref) : Bool := u.names.contains r.name || r.age ≤ max

/-- The images that instances run, or that references lead to. -/
def digests (u : Used) (max : Nat) (s : Store) : List String :=
  u.digests ++ (s.refs.filter (refStays u max)).map (·.digest)

def imageStays (u : Used) (max : Nat) (s : Store) (i : Image) : Bool :=
  (digests u max s).contains i.id || i.age ≤ max

/-- A disk's base is known by its file, wherever it was. -/
def baseStays (u : Used) (max : Nat) (b : Image) : Bool :=
  u.names.contains b.id || u.disks.any (fun | .on _ file => file == b.id | .unreadable => false) ||
    b.age ≤ max

/-- With a disk that can't be read, it isn't known which base images are needed. -/
def readable (u : Used) : Bool := !u.disks.contains .unreadable

def gc (u : Used) (max : Nat) (s : Store) : Store where
  refs := s.refs.filter (refStays u max)
  images := s.images.filter (imageStays u max s)
  bases := if readable u then s.bases.filter (baseStays u max) else s.bases

variable {u : Used} {max : Nat} {s : Store}

/-- **An image that runs, or that a snapshot has the memory of, stays**, whatever its
tag means now. -/
theorem running_stays {i : Image} (h : i ∈ s.images) (hu : i.id ∈ u.digests) :
    i ∈ (gc u max s).images := by
  simp [gc, imageStays, digests, h, hu]

/-- **What a workload names can still be started** when its registry can't be reached:
the reference stays, and the image it leads to. -/
theorem named_stays {r : Ref} {i : Image} (hr : r ∈ s.refs) (hn : r.name ∈ u.names)
    (hi : i ∈ s.images) (hd : i.id = r.digest) :
    r ∈ (gc u max s).refs ∧ i ∈ (gc u max s).images := by
  have h : r ∈ s.refs.filter (refStays u max) := by simp [refStays, hr, hn]
  refine ⟨h, List.mem_filter.2 ⟨hi, ?_⟩⟩
  have : i.id ∈ digests u max s :=
    List.mem_append_right _ (List.mem_map.2 ⟨r, h, hd.symm⟩)
  simp [imageStays, this]

/-- No reference that is left leads to an image that was deleted. -/
theorem no_dangling {r : Ref} {i : Image} (hr : r ∈ (gc u max s).refs)
    (hi : i ∈ s.images) (hd : i.id = r.digest) : i ∈ (gc u max s).images := by
  refine List.mem_filter.2 ⟨hi, ?_⟩
  have : i.id ∈ digests u max s :=
    List.mem_append_right _ (List.mem_map.2 ⟨r, hr, hd.symm⟩)
  simp [imageStays, this]

/-- **No VM's disk loses the image it was made from**, wherever ownlab's data was when
it was. -/
theorem base_stays {b : Image} (h : b ∈ s.bases) {dir : String} (hd : .on dir b.id ∈ u.disks) :
    b ∈ (gc u max s).bases := by
  unfold gc
  dsimp only
  split
  · refine List.mem_filter.2 ⟨h, ?_⟩
    have : u.disks.any (fun | .on _ file => file == b.id | .unreadable => false) = true :=
      List.any_eq_true.2 ⟨_, hd, by simp⟩
    simp [baseStays, this]
  · exact h

/-- If there is a disk that can't be read, all base images stay. -/
theorem unreadable_stays (h : .unreadable ∈ u.disks) : (gc u max s).bases = s.bases := by
  simp [gc, readable, h]

/-- **What came into use since it was looked at what is used stays**, as using an image
notes when: `u` is what was used a while ago, not more than `max`. -/
theorem recent_stays {i : Image} (ha : i.age ≤ max) :
    (i ∈ s.images → i ∈ (gc u max s).images) ∧ (i ∈ s.bases → i ∈ (gc u max s).bases) := by
  refine ⟨fun h => ?_, fun h => ?_⟩
  · simp [gc, imageStays, h, ha]
  · unfold gc; dsimp only; split
    · simp [baseStays, h, ha]
    · exact h

/-- **All others go**, and nothing comes. -/
theorem images_iff {i : Image} : i ∈ (gc u max s).images ↔ i ∈ s.images ∧
    (i.age ≤ max ∨ i.id ∈ u.digests ∨
      ∃ r ∈ s.refs, r.digest = i.id ∧ (r.name ∈ u.names ∨ r.age ≤ max)) := by
  simp only [gc, imageStays, digests, refStays, List.mem_filter, Bool.or_eq_true,
    List.contains_iff_mem, List.mem_append, List.mem_map, decide_eq_true_eq]
  constructor
  · rintro ⟨h, (h' | ⟨r, ⟨hr, hs⟩, hd⟩) | h'⟩
    · exact ⟨h, .inr (.inl h')⟩
    · exact ⟨h, .inr (.inr ⟨r, hr, hd, hs⟩)⟩
    · exact ⟨h, .inl h'⟩
  · rintro ⟨h, h' | h' | ⟨r, hr, hd, hs⟩⟩
    · exact ⟨h, .inr h'⟩
    · exact ⟨h, .inl (.inl h')⟩
    · exact ⟨h, .inl (.inr ⟨r, ⟨hr, hs⟩, hd⟩)⟩

end Ownlab.Images
