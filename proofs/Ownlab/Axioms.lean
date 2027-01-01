import Lean.Elab.Command
import Lean.Util.CollectAxioms
import Ownlab.Sleep
import Ownlab.Apply
import Ownlab.Buckets
import Ownlab.Chunked
import Ownlab.Clients
import Ownlab.CloudInit
import Ownlab.Daemon
import Ownlab.Dns
import Ownlab.Grants
import Ownlab.Images
import Ownlab.Instances
import Ownlab.Ipam
import Ownlab.Layers
import Ownlab.Learned
import Ownlab.Limiter
import Ownlab.Listeners
import Ownlab.Listing
import Ownlab.Loads
import Ownlab.Mountpoints
import Ownlab.Guest
import Ownlab.Modules
import Ownlab.Life
import Ownlab.Follow
import Ownlab.Flows
import Ownlab.Requests
import Ownlab.Client
import Ownlab.Output
import Ownlab.Metadata
import Ownlab.Disks
import Ownlab.Endings
import Ownlab.Logs
import Ownlab.Serve
import Ownlab.Tokens
import Ownlab.Mounts
import Ownlab.RepoNames
import Ownlab.Names
import Ownlab.PolicyText
import Ownlab.Published
import Ownlab.Reconcile
import Ownlab.Registry
import Ownlab.SignIn
import Ownlab.Sigv4
import Ownlab.Renewal
import Ownlab.Resize
import Ownlab.Small
import Ownlab.Snapshots
import Ownlab.Storage
import Ownlab.Store
import Ownlab.Tailnet
import Ownlab.Trash
import Ownlab.Upkeep
import Ownlab.Uplink
import Ownlab.Vmm
import Ownlab.Web
import Ownlab.Relay
import Ownlab.Edges
import Ownlab.Startup

/-!
# What the proofs rest on

The build fails if one of these theorems comes to depend on anything but Lean's
standard axioms: on `sorry`, for one.
-/

open Lean Elab Command in
/-- Check that theorems use no axioms but the standard ones. -/
elab "#standard_axioms " names:ident+ : command => do
  for name in names do
    let name ← liftCoreM <| realizeGlobalConstNoOverloadWithInfo name
    for ax in ← liftCoreM <| collectAxioms name do
      unless ax ∈ [``propext, ``Classical.choice, ``Quot.sound] do
        throwError "{name} depends on the axiom {ax}"

open Ownlab

#standard_axioms
  -- End to end
  PolicyText.isolation
  Daemon.isolation Daemon.projects_isolated Daemon.permitted Daemon.lan_unreachable
  Daemon.addresses_unique Daemon.Reachable.unique
  -- The firewall
  Firewall.forward_accept_iff Firewall.forward_empty Firewall.forward_east_west
  Firewall.forward_not_public Firewall.forward_established Firewall.prerouting_accept_iff
  Firewall.prerouting_source Firewall.input_accept_iff
  Firewall.nested_ranges_fail Firewall.ruleset_loads
  Firewall.outermost_loads Firewall.outermost_same
  Learned.opened Learned.bounded Learned.others_stay Learned.own_bounded
  -- DNS
  Dns.name_unique Dns.parseQuery_spec Dns.response_addresses Dns.response_matches
  -- The tailnet
  Dns.flowOf_packet
  Grants.enter_instance Grants.enter_granted Grants.reach_granted Grants.reach_resolves
  Grants.mistakes_void Grants.workload_exact Grants.plain_matches Grants.star_matches
  Grants.ports_valid
  -- Policies
  Policy.effective_flows Policy.effective_egress Policy.effective_buckets
  Policy.effective_buckets_once
  PolicyText.parse_printRule PolicyText.parse_print_parse PolicyText.parse_printPolicy
  PolicyText.lines_apart PolicyText.egress_print PolicyText.parseRule_ok
  -- Published ports
  Published.no_clash Published.no_clash_own Published.leads_to Published.one_workload
  Listeners.bound_iff Listeners.failed_iff Listeners.freed
  -- S3
  Sigv4.same_request Sigv4.keys_signed Sigv4.params_perm
  Chunked.signed_body Chunked.decode_write
  Buckets.uses_allowed Buckets.hidden Buckets.visible_resolves Buckets.target_styles
  Listing.full_spec Listing.page_spec Listing.pages_full Listing.parseRange_within
  Storage.commit_atomic Storage.delete_atomic Storage.reachable_whole Storage.condition_sound
  Storage.complete_spec
  Web.within_iff Web.approve_sound Web.session_same_origin Web.answered_host Web.token_or_session
  SignIn.access_was_approved SignIn.authorize_approves SignIn.removed_ends SignIn.reuse_ends
  SignIn.renews SignIn.used_spends SignIn.code_once
  -- Ranges and addresses
  Cidr.prefix_iff_interval Cidr.publicPart_public Cidr.publicPart_explicit
  Cidr.publicPart_disjoint Ranges.lookup_elements
  Ipam.allocate_sound Ipam.allocate_none Ipam.capacity_correct Ipam.allocateSubnet_sound
  Ipam.allocateSubnet_none Ipam.allocateSubnet6_sound Ipam.address6_inj Ipam.address6_inside
  Ipam.used_free
  -- The rest
  Limiter.limits_hold Limiter.refused_iff Limiter.others_get_in Limiter.no_underflow Limiter.no_leak
  backoff_bounds exact_value exact_unit path_unique dns_unique
  Names.answer_own_project Names.answer_finds Names.forwarded Names.tailnet_hidden
  Uplink.resolve_safe Uplink.forbidden4_iff
  Trash.step_effect Trash.effects_all Trash.recovered Trash.delete_safe Trash.create_safe Trash.restore_safe Trash.rollBack_safe Trash.purge_safe Trash.attached
  Reconcile.start_free Reconcile.one_at_a_time Reconcile.finishing Reconcile.gets_there Reconcile.none_left Reconcile.mark_done Reconcile.done_once Reconcile.comes_back Reconcile.backs_off Reconcile.runs_iff Reconcile.new_waits Reconcile.clock_back Reconcile.outdated_spec
  Upkeep.outdated_only Upkeep.newer_left Upkeep.never_shrinks Upkeep.outgrown_spec
  Resize.settles Resize.live
  Metadata.who_iff Metadata.secret_iff Metadata.credential_current Metadata.authorize_iff Metadata.create_works
  Layers.merge_tree Layers.empty_tree Layers.whiteout_spec Layers.opaque_spec Layers.deleted_stays Layers.place_spec Layers.add_some
  Registry.route_path Registry.empty_good Registry.step_good Registry.gc_spec Registry.no_leak
  Clients.allows_iff Clients.public_spec Clients.read_encode Clients.read_limited
  Snapshots.restore_spec Snapshots.fork_spec Snapshots.step_ready Snapshots.step_kept Snapshots.restore_pending Snapshots.step_found
  Vmm.room_spec Vmm.queues_agree Vmm.adapt_spec
  Tailnet.update_last Tailnet.device_spec
  Buckets.only_meant
  Apply.rest_stays Apply.volume_kept Apply.bucket_kept Apply.not_taken_over Apply.plan_exact Apply.plan_exact' Apply.desired_good Apply.again_nothing Apply.empty_plan
  Images.running_stays Images.named_stays Images.no_dangling Images.base_stays Images.unreadable_stays Images.recent_stays Images.images_iff
  CloudInit.parts_combine CloudInit.both_kept CloudInit.mime_nested
  Store.load_save Store.others_kept Store.save_elsewhere Store.save_owned Store.replaced_forgotten Store.addRun_owned Store.updateRun_owned Store.updateWorkload_owned Store.emptied Store.scan_spec Store.range_spec
  Mountpoints.resolve_plain Mountpoints.none_hidden Mountpoints.all_mounted
  Guest.not_root Guest.unknown_number Guest.stop_kept Guest.told_own Guest.told_all
  Modules.order_spec
  Follow.read_next Follow.read_all Follow.put_before
  Flows.empty_good Flows.step_good Flows.steady
  Requests.nothing_missing Requests.others_stay Requests.database_stays Requests.data_kept
  Output.all_sent Output.sent_prefix
  Client.answer_own Client.edit_spec Client.pinned_right Client.pinned_again Client.replace_spec
  Client.named_valid
  Life.nothing_left Life.stops Life.forward Life.not_started
  Endings.succeeded_iff Endings.crash_fails Endings.gone_fails Endings.agree
  Disks.base_spec Disks.base_kept
  Serve.ask_spec Serve.served_iff
  Tokens.authenticate_iff
  Logs.capped Logs.tail_spec Logs.write_good
  Mounts.written_once Mounts.one_instance Mounts.ask_free
  RepoNames.component_plain RepoNames.tag_plain RepoNames.split_inj
  Renewal.request_works Renewal.request_good Renewal.restart_good Renewal.later_good Renewal.issued_good
  Relay.in_order Relay.heard_out
  Startup.running_is_running Startup.only_old_settled Startup.settle_settles Startup.settle_ended
  Startup.restore_undone
  turn_mem turn_all left_nil left_database
  Edges.heldIn_all Edges.current_agrees Edges.earlier_says_nothing Edges.only_safe
  Sleep.awake_in_use Sleep.falls_asleep Sleep.does_sleep Sleep.stays_awake Sleep.awake_otherwise
  Published.wakes_its_own
  Edges.same_runtime Edges.split_sum Edges.said_iff Edges.workload_iff Edges.matching_only
