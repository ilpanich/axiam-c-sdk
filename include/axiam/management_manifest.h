/**
 * @file management_manifest.h
 * @brief CONTRACT.md §27.6/§27.7 declarative layer — describe a tenant, plan, apply.
 *
 * The imperative surface is fine for one change. It is a poor way to describe a TENANT,
 * because re-running it either fails on the second run or makes the caller hand-write
 * "does this exist already?" for every object. A manifest is re-runnable by
 * construction: apply it twice and the second run sends nothing.
 *
 * Four properties constrain everything here, and are worth knowing before running one
 * against production:
 *
 * - **Plan writes nothing.** ::axiam_mgmt_plan issues reads and reports the difference.
 *   Safe against production, safe in CI, safe on a schedule.
 * - **Apply stops at the first failure and does NOT roll back** (§27.7). The report says
 *   what landed, what failed, and what was never attempted — a partial apply is a state
 *   an operator resumes from, and an automatic rollback would fire a second wave of
 *   writes exactly when the server is saying something is wrong.
 * - **Ordering is derived, not declared.** By kind, then by dependency, then by key. The
 *   tie-break on key is what makes a plan stable across runs.
 * - **Omission is never deletion**, with one exception: for a role a subject's `roles[]`
 *   names, that list is complete, and an assignment of the role on a scope it does not list
 *   is removed (AXIAM_MGMT_BINDING_REMOVE). Run `plan` first. No entity is ever deleted.
 *
 * Entities are addressed by a manifest-local `key`, never by a server-assigned UUID —
 * that is what lets the same manifest mean the same thing against a fresh tenant and an
 * existing one, since a UUID does not exist until the first apply.
 */

#ifndef AXIAM_MANAGEMENT_MANIFEST_H
#define AXIAM_MANAGEMENT_MANIFEST_H

#include <stddef.h>

#include "axiam/management.h"
#include "axiam/management_models.h"
#include "axiam/sensitive.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * The entity kinds a manifest can declare.
 *
 * The order of these constants IS the order an apply runs them in — the dependency order
 * §27.6 requires be derived rather than written down by the caller. A role cannot be
 * granted a permission that does not exist yet, and a group cannot be assigned a role
 * that does not exist yet. AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT (contract 1.51, §27.6.1)
 * sorts LAST because §27.6 rule 5's full order puts "service accounts" and their
 * bindings after "groups" and group bindings; group role bindings are applied between
 * the GROUP and SERVICE_ACCOUNT phases (see axiam_mgmt_apply()'s doc comment), and
 * service-account role bindings after the SERVICE_ACCOUNT phase.
 */
typedef enum axiam_mgmt_manifest_kind {
    AXIAM_MGMT_MANIFEST_RESOURCE = 0, /**< Hierarchical; matched by name within its parent. */
    AXIAM_MGMT_MANIFEST_PERMISSION,   /**< A permission (an action). Depends on nothing. */
    AXIAM_MGMT_MANIFEST_ROLE,         /**< A role. Depends on permissions. */
    AXIAM_MGMT_MANIFEST_GROUP,        /**< A group. Depends on roles. */
    AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT /**< A service account (contract 1.51, §27.6.1). */
} axiam_mgmt_manifest_kind_t;

/**
 * One role-binding declaration inside a `groups[]` or `service_accounts[]` entity's
 * `roles[]` list (CONTRACT.md §27.6.1 item 2). Every `roles[]` entry is one of two
 * shapes on the wire: a bare role key (no resource, no inheritance question), or this
 * object naming a resource scope and, only when `false`, `inherit`.
 */
typedef struct axiam_mgmt_role_binding {
    const char *role_key;     /**< Manifest-local key of the role this binds. */
    /**
     * Manifest-local key of the resource this binding is scoped to, or NULL for the
     * PLAIN shape (no resource, reaches wherever the role does).
     */
    const char *resource_key;
    /**
     * 1 sends `inherit: false` on the wire (server T22.11's non-inheritable
     * assignment). 0 OMITS the `inherit` key entirely — CONTRACT.md §27.6.1 item 2 is
     * explicit that an SDK MUST NOT send `inherit: true` explicitly, so that an
     * inheritable binding's body stays byte-for-byte a pre-1.51 body. There is
     * therefore no third state: a binding either asks to stop inheritance, or it says
     * nothing about it.
     */
    int inherit_false;
} axiam_mgmt_role_binding_t;

/**
 * What a plan intends to do to one declared entity.
 *
 * There is deliberately no DELETE. §27.6 is explicit that omission is never deletion: a
 * manifest describes what must exist, not everything that may exist, and a tenant almost
 * always holds objects no manifest mentions. Leaving the action out of the enum makes
 * that structural rather than a matter of discipline.
 */
typedef enum axiam_mgmt_change_action {
    AXIAM_MGMT_CHANGE_UNCHANGED = 0, /**< Already matches; nothing will be sent. */
    AXIAM_MGMT_CHANGE_CREATE,        /**< Does not exist; will be created. */
    AXIAM_MGMT_CHANGE_UPDATE         /**< Exists but differs; updated in place. */
} axiam_mgmt_change_action_t;

/** One entity a manifest declares must exist. */
typedef struct axiam_mgmt_manifest_entity {
    axiam_mgmt_manifest_kind_t kind; /**< What sort of object this is. */
    const char *key;                 /**< Manifest-local identity, unique within its kind. */
    const char *name;                /**< The name the server knows it by; also the match key. */
    const char *description;         /**< Human-readable description; may be NULL. Ignored
                                          for a resource: the server stores none. */
    const char *resource_type;       /**< For a resource: its `resource_type`. */
    const char *action;              /**< For a permission: the action it names. */
    int is_global;                   /**< For a role: whether it applies tenant-wide. */
    /**
     * For a resource: its `metadata`, as a JSON OBJECT string (e.g. `"{}"` or
     * `"{\"env\":\"prod\"}"`), or NULL when not stated (CONTRACT.md §27.6.1 item 1).
     * Sent on Create and, when stated, on Update; drift is JSON value equality of the
     * WHOLE object, with a stated `"{}"` equal to what the server returns for none —
     * never a key-by-key merge.
     */
    const char *metadata_json;
    /**
     * For a group or service account: its role bindings (CONTRACT.md §27.6.1 item 2).
     * NULL/0 declares no bindings for this subject — existing bindings on it are left
     * alone either way (§27.6 rule 4: deletion is opt-in and this manifest form has
     * none at all for bindings), never removed.
     */
    const axiam_mgmt_role_binding_t *roles;
    size_t roles_count;
    /**
     * Key of the entity this one must be applied after, beyond what `kind` already
     * orders — a parent resource, or a permission a role grants. NULL for none.
     *
     * A KEY, never a UUID: a manifest describes a tenant that may not exist yet.
     */
    const char *depends_on;
} axiam_mgmt_manifest_entity_t;

/**
 * Whether a manifest STATES an optional member, states it as "none", or is silent
 * (CONTRACT.md §27.6 rule 3 and §27.6.2 item 4).
 *
 * C has no `null` to assign, so the three states of a `network` spec's optional members are
 * explicit. A member left at `AXIAM_MGMT_FIELD_UNSTATED` -- the zero value, so a
 * zero-initialised spec is silent about everything -- is never an assertion: `plan` does not
 * compare it, and an `Update` CARRIES the read's value. `AXIAM_MGMT_FIELD_SET` states the
 * value. `AXIAM_MGMT_FIELD_NULL` is "none": the key is left OUT of a replacement body, which
 * is how a replacement clears an optional member, and `null` is never sent.
 */
typedef enum axiam_mgmt_field_state {
    AXIAM_MGMT_FIELD_UNSTATED = 0, /**< Silent: not compared, carried from the read. */
    AXIAM_MGMT_FIELD_SET,          /**< The value is stated. */
    AXIAM_MGMT_FIELD_NULL          /**< Stated as "none": the key is omitted. */
} axiam_mgmt_field_state_t;

/**
 * One `network.segments[]` entry (CONTRACT.md §27.6.2 item 1, contract 1.62).
 *
 * The natural key is **site + kind + name**, where `kind` is the WIRE spelling, `access` or
 * `quarantine`, exactly the value `create_segment` writes and every read returns. There is
 * no `zones` spelling anywhere in a manifest: that is a server-side path segment.
 * `site`, `kind` and `name` are the key and are never drift (§36.3 rule 4); every other
 * member is a field.
 */
typedef struct axiam_mgmt_network_segment_spec {
    const char *key;  /**< Manifest-local key; a profile's `segment` names it. */
    const char *site; /**< The wire `site_key`. */
    const char *kind; /**< `"access"` or `"quarantine"` (anything else is refused before any request). */
    const char *name; /**< The segment's name, unique within its site. */
    long vlan_id;     /**< The VLAN: a segment is always stated with one (create requires it). */
    axiam_mgmt_field_state_t rank_state; /**< The placement rank (`access`); see ::axiam_mgmt_field_state_t. */
    long rank;                           /**< Meaningful when `rank_state` is SET. */
    /**
     * The segment's envelope, in the order the manifest states it, or NULL for silent.
     * COMPARED AS A SET (names are exact strings; a reorder alone is `NoChange`), and SENT
     * in this order. A name listed twice is refused at `plan` with zero wire calls. A
     * non-NULL pointer with `filter_ids_count` 0 states an EMPTY envelope.
     */
    const char *const *filter_ids;
    size_t filter_ids_count;
    axiam_mgmt_field_state_t enabled_state; /**< SET states `enabled`; NULL is the same as UNSTATED. */
    int enabled;                            /**< Meaningful when `enabled_state` is SET. */
} axiam_mgmt_network_segment_spec_t;

/**
 * One `network.profiles[]` entry (§27.6.2 item 1). The natural key is **its segment**: a
 * profile has no name or id of its own and is addressed by the segment's id.
 */
typedef struct axiam_mgmt_network_profile_spec {
    const char *segment;        /**< The `key` of a ::axiam_mgmt_network_segment_spec_t of this manifest. */
    long session_timeout_secs;  /**< Always stated. Judged against the EFFECTIVE (clamped) value as read. */
    /** `"default"` or `"radius_request"`, or NULL for silent. Anything else is refused locally. */
    const char *termination_action;
    axiam_mgmt_field_state_t idle_timeout_state; /**< See ::axiam_mgmt_field_state_t. */
    long idle_timeout_secs;                      /**< Meaningful when SET. */
    axiam_mgmt_field_state_t filter_id_state;    /**< See ::axiam_mgmt_field_state_t. */
    const char *filter_id;                       /**< Meaningful when SET. */
    axiam_mgmt_field_state_t service_type_state; /**< See ::axiam_mgmt_field_state_t. */
    const char *service_type;                    /**< `"framed_user"` when SET (anything else is refused locally). */
} axiam_mgmt_network_profile_spec_t;

/**
 * The `network.policy` singleton (§27.6.2 item 1): the tenant's Session-Timeout cap. A
 * tenant has exactly one, so it has no key and a manifest carries at most one (here: a
 * pointer, so a second is not expressible).
 */
typedef struct axiam_mgmt_network_policy_spec {
    long session_timeout_max_secs; /**< The cap: 300 to 86 400, the server's to check. */
} axiam_mgmt_network_policy_spec_t;

/**
 * A declarative description of the state a tenant must be in.
 *
 * The first two members are the whole of it up to contract 1.62; the rest are appended and
 * zero for a manifest without a `network` section, which plans exactly as it did before.
 */
typedef struct axiam_mgmt_manifest {
    const axiam_mgmt_manifest_entity_t *entities; /**< Everything declared. */
    size_t count;                                 /**< How many. */
    /* ---- contract 1.62, §27.6.2: the `network` namespace -------------------------- */
    const axiam_mgmt_network_segment_spec_t *network_segments; /**< `network.segments[]`, or NULL. */
    size_t network_segments_count;                             /**< How many. */
    const axiam_mgmt_network_profile_spec_t *network_profiles; /**< `network.profiles[]`, or NULL. */
    size_t network_profiles_count;                             /**< How many. */
    const axiam_mgmt_network_policy_spec_t *network_policy;    /**< `network.policy`, or NULL. */
} axiam_mgmt_manifest_t;

/** One entry in a plan: what would happen to one entity, and why. */
typedef struct axiam_mgmt_planned_change {
    const axiam_mgmt_manifest_entity_t *entity; /**< The declaration this is for. */
    axiam_mgmt_change_action_t action;          /**< What would be done. */
    char *id;                                   /**< Server id when it already exists, else NULL. */
} axiam_mgmt_planned_change_t;

/**
 * What a plan intends to do to one declared role binding (CONTRACT.md §27.6.1).
 *
 * A binding's natural key is `(subject, role, resource)`, tenant-wide being a scope of its
 * own, and `inherit` is a field. For each subject and role the manifest names, `plan`
 * compares the listed scopes with all of the subject's assignments of that role; a role the
 * manifest does not name for the subject is left alone. Within one subject and role the
 * entries are ordered CREATE, UPDATE, NOCHANGE, REMOVE, so a moved role is assigned on the
 * new resource before it is taken from the old one.
 */
typedef enum axiam_mgmt_binding_action {
    AXIAM_MGMT_BINDING_NOCHANGE = 0, /**< The server's assignment already matches. */
    AXIAM_MGMT_BINDING_CREATE,       /**< Listed, not held: assign. */
    AXIAM_MGMT_BINDING_UPDATE,       /**< Held with another inherit: unassign, then assign. */
    AXIAM_MGMT_BINDING_REMOVE        /**< Held, not listed: unassign, naming that resource. */
} axiam_mgmt_binding_change_action_t;

/**
 * One entry in a plan: what would happen to one role binding.
 *
 * `old_resource_id`/`old_inherit` are the SERVER's assignment for an UPDATE and a REMOVE
 * (`old_resource_id` NULL means tenant-wide). `old_tenant_scope` is that assignment's
 * `tenant_scope`; on a CREATE it is the `tenant_scope` the new assignment will carry, taken
 * from the assignments of the role the subject already holds, or NULL.
 *
 * A REMOVE has no declaration: its `binding` is the plan's own, naming the role, with
 * `resource_key` set only when the manifest declares the removed resource.
 */
typedef struct axiam_mgmt_planned_binding {
    const axiam_mgmt_manifest_entity_t *subject; /**< The group or service_account entity. */
    const axiam_mgmt_role_binding_t *binding;    /**< Of `subject->roles[]`, or the plan's own. */
    axiam_mgmt_binding_change_action_t action;
    char *old_resource_id;          /**< The server's resource_id, or NULL (tenant-wide). */
    int old_inherit;                /**< The server's inherit. */
    char **old_tenant_scope;        /**< See above; NULL when absent. */
    size_t old_tenant_scope_count;
} axiam_mgmt_planned_binding_t;

/** Which `network` object a ::axiam_mgmt_planned_network_t is for. */
typedef enum axiam_mgmt_network_item {
    AXIAM_MGMT_NETWORK_POLICY = 0, /**< The tenant's cap: `NoChange` or `Update`, never `Create`. */
    AXIAM_MGMT_NETWORK_SEGMENT,    /**< A segment: `create_segment` / `replace_segment`. */
    AXIAM_MGMT_NETWORK_PROFILE     /**< A segment's reply profile: `create_profile` / `replace_profile`. */
} axiam_mgmt_network_item_t;

/**
 * What a plan intends to do to one `network` object (CONTRACT.md §27.6.2 item 3).
 *
 * The read the decision was made on is kept, because an `Update`'s body is BUILT FROM IT
 * (item 4): every stated member replaces the read's and every unstated one is carried, with
 * the `version` the plan read. All of the pointers are owned by the plan.
 */
typedef struct axiam_mgmt_planned_network {
    axiam_mgmt_network_item_t item;                          /**< Policy, segment or profile. */
    axiam_mgmt_change_action_t action;                       /**< What would be done. */
    const axiam_mgmt_network_segment_spec_t *segment_spec;   /**< SEGMENT: its spec; PROFILE: its segment's. */
    const axiam_mgmt_network_profile_spec_t *profile_spec;   /**< PROFILE only. */
    const axiam_mgmt_network_policy_spec_t *policy_spec;     /**< POLICY only. */
    axiam_mgmt_network_policy_response_t *read_policy;       /**< POLICY, as read. */
    axiam_mgmt_network_segment_response_t *read_segment;     /**< SEGMENT, and a PROFILE's segment, as read; NULL when it does not exist yet. */
    axiam_mgmt_network_reply_profile_t *read_profile;        /**< PROFILE, as read (the EFFECTIVE profile); NULL when none. */
    /**
     * Filled by ::axiam_mgmt_apply on a SEGMENT item that wrote: the id and the `version` of
     * the WRITE'S RESPONSE, which is what a profile that follows sends as `segment_version`
     * (the segment write moved it; the one `plan` read would be `409 stale_version`). NULL
     * and 0 until then, and for an item that wrote nothing.
     */
    char *applied_segment_id;
    long applied_segment_version;
} axiam_mgmt_planned_network_t;

/**
 * What ::axiam_mgmt_plan produced: the ordered changes an apply would make.
 *
 * Includes the UNCHANGED entries as well, so a reader sees what was considered and not
 * only what moved. `bindings` is a SEPARATE ordered list (role bindings are relationships
 * between two entities, not entities themselves — see axiam_mgmt_apply()'s doc comment
 * for exactly where each bindings entry runs relative to `changes`).
 */
typedef struct axiam_mgmt_plan {
    axiam_mgmt_planned_change_t *changes; /**< Every declared entity, in apply order. */
    size_t count;                         /**< How many. */
    size_t pending;                        /**< How many would actually send a request. */
    axiam_mgmt_planned_binding_t *bindings; /**< Every role binding entry, in apply order. */
    size_t binding_count;
    size_t binding_pending;                 /**< How many bindings would actually send a request. */
    /**
     * The `network` objects (contract 1.62, §27.6.2): the policy, then the segments (in key
     * order), then the profiles (in their segments' order), appended after everything above.
     */
    axiam_mgmt_planned_network_t *network;
    size_t network_count;
    size_t network_pending; /**< How many of them would actually send a request. */
} axiam_mgmt_plan_t;

/** Free a plan and everything it owns. Safe to pass NULL. */
void axiam_mgmt_plan_free(axiam_mgmt_plan_t *plan);

/**
 * The one-time secret an `apply`'s `Create` of one `service_accounts[]` entry
 * returned (CONTRACT.md §27.5 rule 5). `key` is the entity's manifest-local key, so a
 * caller matches it back to the spec it declared; `client_secret` is exactly what
 * `service_accounts.create` returned, `Sensitive<T>` as always.
 */
typedef struct axiam_mgmt_created_secret {
    char *key;                        /**< Manifest-local key of the service_accounts[] entry. */
    axiam_sensitive_t *client_secret; /**< Returned ONCE; §27.5 rule 3. */
} axiam_mgmt_created_secret_t;

/**
 * What ::axiam_mgmt_apply actually did — including, when it stopped early, what it had
 * already done.
 *
 * This is the recovery tool. `applied` is how many entity changes landed, in order;
 * `failed` is the index of the one that did not (or -1); `remaining` is how many were
 * never attempted. `bindings_applied`/`failed_binding`/`bindings_remaining` are the
 * same three, for the binding phase — entity changes and binding changes are reported
 * separately because they are two different arrays in the plan (see
 * axiam_mgmt_plan_t), not because they run at unrelated times; axiam_mgmt_apply()'s doc
 * comment gives the exact interleaving.
 *
 * `created_secrets` is filled incrementally as each service-account `Create` lands —
 * CONTRACT.md §27.5 rule 5's "the outcome MUST be returned even when a later action of
 * the same apply fails": a caller reads it however apply() returns, success or not.
 * Free with ::axiam_mgmt_apply_report_dispose.
 */
typedef struct axiam_mgmt_apply_report {
    size_t applied;   /**< How many entity changes landed. */
    long failed;      /**< Index into `changes` of the failing one, or -1 when none failed. */
    size_t remaining; /**< How many entity changes were never attempted because of the failure. */

    size_t bindings_applied;   /**< How many binding changes landed. */
    long failed_binding;       /**< Index into `bindings` of the failing one, or -1. */
    size_t bindings_remaining; /**< How many binding changes were never attempted. */
    /**
     * A failed CREATE leaves the subject as it was; a failed REMOVE leaves that assignment
     * in place, named in the error message. Running the apply again finishes it.
     *
     * For an `AXIAM_MGMT_BINDING_UPDATE` whose ASSIGN half failed (the unassign
     * having already landed): 1 once a restore of the previous binding was attempted,
     * and, of those, 1 again if it succeeded. Both 0 when no rebind failed this way.
     * When the restore failed, `restore_error` (the last member) says why.
     */
    int restore_attempted;
    int restore_succeeded;

    axiam_mgmt_created_secret_t *created_secrets; /**< One per service-account Create. */
    size_t created_secrets_count;

    /* ---- contract 1.62, §27.6.2: the `network` namespace ---------------------------- */
    size_t network_applied;   /**< How many network writes landed. */
    long failed_network;      /**< Index into the plan's `network` of the failing one, or -1. */
    size_t network_remaining; /**< How many network writes were never attempted because of it. */
    /**
     * The failing write's `409` `reason_code` (§36.3 rule 2, §27.6.2 item 5) -- `stale_version`,
     * `strands_profile`, `duplicate_vlan`, a value this SDK does not know, ... -- or "" when
     * the failure was not a `409`. The same string is `axiam_error_t::reason_code`.
     * A manifest author branches on this, never on the message.
     */
    char network_reason_code[48];

    /**
     * §27.6.1: the restore's own error, when `restore_attempted` is 1 and
     * `restore_succeeded` is 0; `kind` is AXIAM_OK otherwise. The failed assign's error is
     * the one axiam_mgmt_apply() returns, not this one. Held by value: the report owns it,
     * and there is nothing to free.
     */
    axiam_error_t restore_error;
} axiam_mgmt_apply_report_t;

/**
 * Release everything an apply report owns (the created-secrets list, each one
 * Sensitive and zeroized on release). Does NOT reset the scalar fields — call this once
 * you are done reading them. Safe to pass NULL, and safe on a report axiam_mgmt_apply()
 * never touched (all-zero).
 */
void axiam_mgmt_apply_report_dispose(axiam_mgmt_apply_report_t *report);

/**
 * Compute what an apply would do. Sends only reads (§27.6).
 *
 * Validates the manifest BEFORE the first request: a dangling `depends_on`, a cycle, or a
 * duplicate key is refused up front, because §27.7 gives apply no rollback and
 * discovering it halfway through leaves a tenant in a state nobody described. A refusal
 * is `AXIAM_ERR_NETWORK` with `transport_cause` 400: 400 with no HTTP exchange is a local
 * refusal, as for the generated operations (`axiam_local_refusal`).
 *
 * @param c        The client. Must have an active session.
 * @param manifest The desired state.
 * @param out      Receives the plan; free with ::axiam_mgmt_plan_free.
 * @param err      Filled on failure; may be NULL.
 * @return AXIAM_OK on success, or the failing kind.
 */
axiam_error_kind_t axiam_mgmt_plan(axiam_client_t *c,
                                   const axiam_mgmt_manifest_t *manifest,
                                   axiam_mgmt_plan_t **out,
                                   axiam_error_t *err);

/**
 * Apply a manifest, stopping at the first failure and NOT rolling back (§27.7).
 *
 * Re-plans internally rather than taking a plan, so what is applied is computed against
 * the tenant's state NOW. A plan from an earlier run describes a tenant that may have
 * moved since, and applying it would either duplicate work or fail on a conflict.
 *
 * Ordering (CONTRACT.md §27.6 rule 5's full order, restricted to what this port's
 * manifest covers): `resources` → `permissions` → `roles` → `groups` →
 * `group role bindings` → `service_accounts` → `service-account role bindings`. Both
 * binding phases run between the entity phases on either side of them — a group's
 * bindings are applied once every declared group exists (so a binding naming a
 * just-created group has an id to bind), and before any service account is created, and
 * likewise for service-account bindings after every declared service account exists.
 *
 * Contract 1.62 (§27.6.2) appends a last phase: the `network` namespace -- the policy, then
 * the segments (in key order), then the profiles (in their segments' order). A profile
 * follows its segment, and sends as `segment_version` the `version` of the segment write's
 * RESPONSE when this apply wrote it. Every `replace_*` body is built from the read and carries
 * the version the plan read; nothing is retried, and a `409` is that action's failure: the
 * apply stops, and the report carries the `reason_code`. Pruning is not offered, for
 * `network` as for every namespace of this port: omission is never deletion.
 *
 * Returns AXIAM_OK only when every planned change (entity AND binding) landed; on a
 * partial apply it returns the failing kind AND fills `report`, which is what tells you
 * where to resume — dispose it with ::axiam_mgmt_apply_report_dispose once you are done
 * reading it, whether or not this call succeeded.
 *
 * @param c        The client. Must have an active session.
 * @param manifest The desired state.
 * @param report   Filled with what happened; may be NULL.
 * @param err      Filled on failure; may be NULL.
 */
axiam_error_kind_t axiam_mgmt_apply(axiam_client_t *c,
                                    const axiam_mgmt_manifest_t *manifest,
                                    axiam_mgmt_apply_report_t *report,
                                    axiam_error_t *err);

/**
 * Validate a manifest without contacting the server.
 *
 * Every check here can be made from the manifest alone: a duplicate key, a `depends_on`
 * naming an entity nobody declares, or a dependency cycle. Exposed separately so a
 * caller can check a manifest at start-up rather than at apply time.
 */
axiam_error_kind_t axiam_mgmt_manifest_validate(const axiam_mgmt_manifest_t *manifest,
                                                axiam_error_t *err);

#ifdef __cplusplus
}
#endif

#endif /* AXIAM_MANAGEMENT_MANIFEST_H */
