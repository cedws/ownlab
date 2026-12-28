/-!
# What a VM's disk is based on

`vm_disk_base` in `ownlab-image/src/vm.rs`. The VM's disk names its base image, and the VMM,
which can write to that disk, gets to read whatever file is accepted here.
-/

namespace Ownlab.Disks

/-- An absolute path as `std::path::Path` takes it apart: without what is empty or `.`. -/
abbrev Path := List String

def path (parts : List String) : Path := parts.filter fun p => p != "" && p != "."

/-- The file that the kernel finds there, there being no links. -/
def follow (p : Path) : Path := p.foldl (fun at' c => if c = ".." then at'.dropLast else at' ++ [c]) []

/-- `vm_disk_base`: `dir` is where downloaded images are, `source` the workload's image if
that is a file. -/
def base (files : List Path) (dir : Path) (source : Option Path) (named : Path) : Option Path :=
  if (named ≠ [] ∧ named.dropLast = dir) ∨ some named = source then
    if follow named ∈ files then some named else none
  else none

theorem follow_append (p : Path) (c : String) :
    follow (p ++ [c]) = if c = ".." then (follow p).dropLast else follow p ++ [c] := by
  simp [follow, List.foldl_append]

/-- **The VMM reads no file but a downloaded image or the workload's own.** `dir` is a
directory, and so is the one it is in. -/
theorem base_spec {files : List Path} {dir : Path} {source : Option Path} {named b : Path}
    (hd : (follow dir).dropLast ∉ files) (h : base files dir source named = some b) :
    some b = source ∨ ∃ name, name ≠ ".." ∧ follow b = follow dir ++ [name] := by
  unfold base at h
  split at h
  · rename_i ho
    split at h
    · rename_i hf
      cases h
      rcases ho with ⟨hn, hp⟩ | hs
      · refine .inr ?_
        have he : named = dir ++ [named.getLast hn] := by
          rw [← hp]; exact (List.dropLast_concat_getLast hn).symm
        rw [he, follow_append] at hf ⊢
        split at hf
        · exact absurd hf hd
        · rename_i hc
          exact ⟨_, hc, by simp [hc]⟩
      · exact .inl hs
    · cases h
  · cases h

/-- **A VM keeps its base image**, whatever its workload's image is now. -/
theorem base_kept {files : List Path} {dir : Path} {source : Option Path} {name : String}
    (hn : name ≠ "..") (hf : follow dir ++ [name] ∈ files) :
    base files dir source (dir ++ [name]) = some (dir ++ [name]) := by
  simp [base, follow_append, hn, hf]

end Ownlab.Disks
