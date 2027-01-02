/*
 * CONTRACT.md §27.6/§27.7 declarative layer. See axiam/management_manifest.h for the
 * four properties that constrain everything below.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "axiam/management_manifest.h"
#include "axiam/management_ops.h"
#include "internal.h"
#include "management_internal.h"

/* Page size used when reading existing state; large enough to make one call usual. */
#define SCAN_LIMIT 200L

/* ---------------------------------------------------------------- */
/* Validation -- BEFORE any request                                 */
/* ---------------------------------------------------------------- */

static const axiam_mgmt_manifest_entity_t *find_key(const axiam_mgmt_manifest_t *m,
                                                    const char *key) {
    if (!key) return NULL;
    for (size_t i = 0; i < m->count; i++) {
        if (m->entities[i].key && strcmp(m->entities[i].key, key) == 0) return &m->entities[i];
    }
    return NULL;
}

/* Keys are unique per KIND: a role and a group may both be "admins". */
static const axiam_mgmt_manifest_entity_t *find_kind(const axiam_mgmt_manifest_t *m,
                                                     axiam_mgmt_manifest_kind_t kind,
                                                     const char *key) {
    for (size_t i = 0; key && i < m->count; i++)
        if (m->entities[i].kind == kind && m->entities[i].key &&
            strcmp(m->entities[i].key, key) == 0)
            return &m->entities[i];
    return NULL;
}

/* What `e->depends_on` names: the entity of its own kind for a resource's parent, otherwise
 * any other entity with that key. */
static const axiam_mgmt_manifest_entity_t *find_dependency(const axiam_mgmt_manifest_t *m,
                                                           const axiam_mgmt_manifest_entity_t *e) {
    if (e->kind == AXIAM_MGMT_MANIFEST_RESOURCE) {
        const axiam_mgmt_manifest_entity_t *parent = find_kind(m, e->kind, e->depends_on);
        if (parent) return parent;
    }
    for (size_t i = 0; e->depends_on && i < m->count; i++)
        if (&m->entities[i] != e && m->entities[i].key &&
            strcmp(m->entities[i].key, e->depends_on) == 0)
            return &m->entities[i];
    return find_key(m, e->depends_on);
}

/* Two bindings' scopes are one when both are tenant-wide or the keys are equal: validate()
 * refuses two specs of one resource. */
static int same_scope(const char *a, const char *b) {
    return (!a || !b) ? !a && !b : strcmp(a, b) == 0;
}

/* ---------------------------------------------------------------- */
/* The `network` namespace -- validation (CONTRACT.md §27.6.2)       */
/* ---------------------------------------------------------------- */

static int blank(const char *text) { return !text || !*text; }

static const axiam_mgmt_network_segment_spec_t *find_segment_spec(const axiam_mgmt_manifest_t *m,
                                                                  const char *key) {
    if (!key) return NULL;
    for (size_t i = 0; i < m->network_segments_count; i++)
        if (m->network_segments[i].key && strcmp(m->network_segments[i].key, key) == 0)
            return &m->network_segments[i];
    return NULL;
}

static axiam_error_kind_t refuse(axiam_error_t *err, const char *msg) {
    /* 400 with no HTTP exchange is a local refusal, as in axiam_local_refusal(). */
    axiam_error_set(err, AXIAM_ERR_NETWORK, 400, msg);
    return AXIAM_ERR_NETWORK;
}

/* The generated `_from_wire` returns 0 for ANY string and yields UNKNOWN for one it does not
 * list (§27.11 rule 1); a value the manifest may SEND is one it decoded to a known constant. */
static int known_termination_action(const char *wire, axiam_mgmt_radius_termination_action_t *out) {
    return axiam_mgmt_radius_termination_action_from_wire(wire, out) == 0 &&
           *out != AXIAM_MGMT_RADIUS_TERMINATION_ACTION_UNKNOWN;
}

static int known_service_type(const char *wire, axiam_mgmt_radius_service_type_t *out) {
    return axiam_mgmt_radius_service_type_from_wire(wire, out) == 0 &&
           *out != AXIAM_MGMT_RADIUS_SERVICE_TYPE_UNKNOWN;
}

/* Everything §27.6.2 item 1 refuses BEFORE any request: a repeated natural key (two segments
 * with one site, kind and name; two profiles for one segment), a Filter-Id listed twice in a
 * segment (the list is compared as a set, and a set has no repeated member), a profile whose
 * `segment` names no segment spec of this manifest (a dangling key, §27.6 rule 2), and a
 * value this SDK cannot spell on the wire. The values themselves -- VLAN range, timeouts,
 * the pattern of a name -- are the server's to judge (§36.3 rule 5). */
static axiam_error_kind_t validate_network(const axiam_mgmt_manifest_t *m, axiam_error_t *err) {
    char msg[256];

    if ((m->network_segments_count && !m->network_segments) ||
        (m->network_profiles_count && !m->network_profiles))
        return refuse(err, "manifest: invalid network arguments");

    for (size_t i = 0; i < m->network_segments_count; i++) {
        const axiam_mgmt_network_segment_spec_t *a = &m->network_segments[i];
        if (blank(a->key)) return refuse(err, "manifest: every network segment needs a key");
        if (blank(a->site) || blank(a->kind) || blank(a->name)) {
            snprintf(msg, sizeof msg, "network segment \"%s\" needs a site, a kind and a name", a->key);
            return refuse(err, msg);
        }
        /* The WIRE spelling, and only it: `zones` is a server-side path segment, and this
         * SDK keeps no mapping to or from it. */
        if (strcmp(a->kind, "access") != 0 && strcmp(a->kind, "quarantine") != 0) {
            snprintf(msg, sizeof msg,
                     "network segment \"%s\": kind \"%s\" is not \"access\" or \"quarantine\" "
                     "(the wire spelling; there is no other)", a->key, a->kind);
            return refuse(err, msg);
        }
        if (a->filter_ids_count && !a->filter_ids)
            return refuse(err, "manifest: invalid network arguments");
        for (size_t f = 0; f < a->filter_ids_count; f++) {
            if (!a->filter_ids[f]) return refuse(err, "manifest: a network segment lists a NULL Filter-Id");
            for (size_t g = f + 1; g < a->filter_ids_count; g++) {
                if (a->filter_ids[g] && strcmp(a->filter_ids[f], a->filter_ids[g]) == 0) {
                    snprintf(msg, sizeof msg,
                             "network segment \"%s\" lists Filter-Id \"%s\" twice -- filter_ids "
                             "is a set (CONTRACT.md \xc2\xa7""27.6.2)", a->key, a->filter_ids[f]);
                    return refuse(err, msg);
                }
            }
        }
        for (size_t j = i + 1; j < m->network_segments_count; j++) {
            const axiam_mgmt_network_segment_spec_t *b = &m->network_segments[j];
            if (b->key && strcmp(a->key, b->key) == 0) {
                snprintf(msg, sizeof msg,
                         "manifest declares network segment \"%s\" twice -- a key must be unique", a->key);
                return refuse(err, msg);
            }
            if (b->site && b->kind && b->name && strcmp(a->site, b->site) == 0 &&
                strcmp(a->kind, b->kind) == 0 && strcmp(a->name, b->name) == 0) {
                snprintf(msg, sizeof msg,
                         "network segments \"%s\" and \"%s\" are one segment (site \"%s\", kind "
                         "\"%s\", name \"%s\") -- the natural key is site + kind + name",
                         a->key, b->key, a->site, a->kind, a->name);
                return refuse(err, msg);
            }
        }
    }

    for (size_t i = 0; i < m->network_profiles_count; i++) {
        const axiam_mgmt_network_profile_spec_t *a = &m->network_profiles[i];
        if (blank(a->segment)) return refuse(err, "manifest: every network profile names its segment");
        if (!find_segment_spec(m, a->segment)) {
            snprintf(msg, sizeof msg,
                     "a network profile names segment \"%s\", which this manifest does not declare",
                     a->segment);
            return refuse(err, msg);
        }
        for (size_t j = i + 1; j < m->network_profiles_count; j++) {
            if (m->network_profiles[j].segment && strcmp(a->segment, m->network_profiles[j].segment) == 0) {
                snprintf(msg, sizeof msg,
                         "manifest declares two network profiles for segment \"%s\" -- a segment "
                         "has at most one", a->segment);
                return refuse(err, msg);
            }
        }
        axiam_mgmt_radius_termination_action_t ta;
        if (a->termination_action &&
            !known_termination_action(a->termination_action, &ta)) {
            snprintf(msg, sizeof msg,
                     "network profile for \"%s\": termination_action \"%s\" is not a value this "
                     "SDK can send", a->segment, a->termination_action);
            return refuse(err, msg);
        }
        axiam_mgmt_radius_service_type_t st;
        if (a->service_type_state == AXIAM_MGMT_FIELD_SET &&
            (!a->service_type || !known_service_type(a->service_type, &st))) {
            snprintf(msg, sizeof msg,
                     "network profile for \"%s\": service_type \"%s\" is not a value this SDK can "
                     "send (the only one is \"framed_user\")", a->segment,
                     a->service_type ? a->service_type : "(null)");
            return refuse(err, msg);
        }
        if (a->filter_id_state == AXIAM_MGMT_FIELD_SET && !a->filter_id)
            return refuse(err, "manifest: a network profile states filter_id and gives none");
    }
    axiam_error_reset(err);
    return AXIAM_OK;
}

axiam_error_kind_t axiam_mgmt_manifest_validate(const axiam_mgmt_manifest_t *manifest,
                                                axiam_error_t *err) {
    if (!manifest || (manifest->count && !manifest->entities)) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "manifest: invalid arguments");
        return AXIAM_ERR_NETWORK;
    }

    char msg[256];

    /* A duplicate key does not merge -- one silently wins, and which one is an accident
     * of ordering. Since the key is also how an entity is referenced, the loser takes
     * every reference to it along. */
    for (size_t i = 0; i < manifest->count; i++) {
        const axiam_mgmt_manifest_entity_t *a = &manifest->entities[i];
        if (!a->key || !*a->key) {
            refuse(err, "manifest: every entity needs a key");
            return AXIAM_ERR_NETWORK;
        }
        for (size_t j = i + 1; j < manifest->count; j++) {
            const axiam_mgmt_manifest_entity_t *b = &manifest->entities[j];
            if (a->kind == b->kind && b->key && strcmp(a->key, b->key) == 0) {
                snprintf(msg, sizeof msg,
                         "manifest declares \"%s\" twice -- a key must be unique within "
                         "its kind", a->key);
                refuse(err, msg);
                return AXIAM_ERR_NETWORK;
            }
        }
        /* §13 row 17 defect #2: `resource_type` is REQUIRED on CreateResourceRequest,
         * and this SDK used to invent "folder" when a manifest left it out -- a
         * default CONTRACT.md never stated. The honest fix is not a different guess;
         * it is refusing to guess. A resource entity with no resource_type is
         * refused HERE, client-side, before any request -- never silently defaulted,
         * and never left to surface as an opaque 400 partway through an apply. */
        if (a->kind == AXIAM_MGMT_MANIFEST_RESOURCE && (!a->resource_type || !a->resource_type[0])) {
            snprintf(msg, sizeof msg,
                     "\"%s\": a resource entity needs a resource_type -- this SDK does "
                     "not default one", a->key);
            refuse(err, msg);
            return AXIAM_ERR_NETWORK;
        }
    }

    /* §27.6.1 item 4: two specs of one kind with one natural name describe one object, and each
     * would remove what the other lists. */
    for (size_t i = 0; i < manifest->count; i++) {
        const axiam_mgmt_manifest_entity_t *a = &manifest->entities[i];
        if (a->kind != AXIAM_MGMT_MANIFEST_ROLE && a->kind != AXIAM_MGMT_MANIFEST_GROUP &&
            a->kind != AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT)
            continue;
        for (size_t j = i + 1; j < manifest->count; j++) {
            const axiam_mgmt_manifest_entity_t *b = &manifest->entities[j];
            if (a->kind == b->kind && a->name && b->name && strcmp(a->name, b->name) == 0) {
                snprintf(msg, sizeof msg,
                         "manifest specs \"%s\" and \"%s\" both name \"%s\" (CONTRACT.md "
                         "\xc2\xa7""27.6.1)", a->key, b->key, a->name);
                refuse(err, msg);
                return AXIAM_ERR_NETWORK;
            }
        }
    }

    /* A resource's natural key is its name within a parent (§27.6 rule 2). */
    for (size_t i = 0; i < manifest->count; i++) {
        const axiam_mgmt_manifest_entity_t *a = &manifest->entities[i];
        if (a->kind != AXIAM_MGMT_MANIFEST_RESOURCE || !a->name) continue;
        for (size_t j = i + 1; j < manifest->count; j++) {
            const axiam_mgmt_manifest_entity_t *b = &manifest->entities[j];
            if (b->kind != a->kind || !b->name || strcmp(a->name, b->name) != 0) continue;
            if (strcmp(a->depends_on ? a->depends_on : "", b->depends_on ? b->depends_on : "") != 0)
                continue;
            snprintf(msg, sizeof msg,
                     "manifest specs \"%s\" and \"%s\" both name \"%s\" under one parent: one "
                     "resource declared twice (CONTRACT.md \xc2\xa7""27.6.1)",
                     a->key, b->key, a->name);
            refuse(err, msg);
            return AXIAM_ERR_NETWORK;
        }
    }

    /* A dangling reference is invisible until apply reaches the entity that needs it, by
     * which point the objects before it are already created. */
    for (size_t i = 0; i < manifest->count; i++) {
        const char *dep = manifest->entities[i].depends_on;
        if (dep && !find_key(manifest, dep)) {
            snprintf(msg, sizeof msg,
                     "\"%s\" depends on \"%s\", which this manifest does not declare",
                     manifest->entities[i].key, dep);
            refuse(err, msg);
            return AXIAM_ERR_NETWORK;
        }
    }

    /* Resources are the realistic source of a cycle: parent_id makes them a tree, and a
     * manifest can describe a shape that is not one. No ordering satisfies a cycle, so
     * the only correct response is to refuse. Walk each chain; a chain longer than the
     * manifest must have revisited something. */
    for (size_t i = 0; i < manifest->count; i++) {
        const axiam_mgmt_manifest_entity_t *e = &manifest->entities[i];
        size_t steps = 0;
        while (e && e->depends_on) {
            if (++steps > manifest->count) {
                snprintf(msg, sizeof msg,
                         "manifest has a dependency cycle reachable from \"%s\"",
                         manifest->entities[i].key);
                refuse(err, msg);
                return AXIAM_ERR_NETWORK;
            }
            e = find_dependency(manifest, e);
        }
    }

    /* §27.6.1 role bindings: every check here needs no server state, so all of it runs
     * before the first request, exactly like the checks above. */
    for (size_t i = 0; i < manifest->count; i++) {
        const axiam_mgmt_manifest_entity_t *subj = &manifest->entities[i];
        if (subj->kind != AXIAM_MGMT_MANIFEST_GROUP &&
            subj->kind != AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT)
            continue;

        for (size_t b = 0; b < subj->roles_count; b++) {
            const axiam_mgmt_role_binding_t *rb = &subj->roles[b];
            const axiam_mgmt_manifest_entity_t *role =
                find_kind(manifest, AXIAM_MGMT_MANIFEST_ROLE, rb->role_key);
            if (!role) {
                snprintf(msg, sizeof msg,
                         "\"%s\" binds role \"%s\", which this manifest does not declare "
                         "as a role", subj->key, rb->role_key ? rb->role_key : "(null)");
                refuse(err, msg);
                return AXIAM_ERR_NETWORK;
            }
            if (rb->resource_key) {
                const axiam_mgmt_manifest_entity_t *res =
                    find_kind(manifest, AXIAM_MGMT_MANIFEST_RESOURCE, rb->resource_key);
                if (!res) {
                    snprintf(msg, sizeof msg,
                             "\"%s\" binds role \"%s\" to resource \"%s\", which this "
                             "manifest does not declare as a resource",
                             subj->key, rb->role_key, rb->resource_key);
                    refuse(err, msg);
                    return AXIAM_ERR_NETWORK;
                }
            }

            /* §27.6.1: a subject holds a role at most once PER SCOPE. The same subject,
             * role and resource twice (inherit aside) is a state the server cannot hold. */
            for (size_t b2 = b + 1; b2 < subj->roles_count; b2++) {
                const axiam_mgmt_role_binding_t *other = &subj->roles[b2];
                if (!other->role_key || strcmp(other->role_key, rb->role_key) != 0) continue;
                if (!same_scope(rb->resource_key, other->resource_key)) continue;
                snprintf(msg, sizeof msg,
                         "\"%s\" binds role \"%s\" %s%s%s twice (CONTRACT.md \xc2\xa7""27.6.1)",
                         subj->key, rb->role_key,
                         rb->resource_key ? "to resource \"" : "tenant-wide",
                         rb->resource_key ? rb->resource_key : "",
                         rb->resource_key ? "\"" : "");
                refuse(err, msg);
                return AXIAM_ERR_NETWORK;
            }

            /* §27.13 S-10 rule 2's two 400s, pre-empted client-side because both need no
             * server state: inherit:false with no resource_id, and inherit:false on a
             * global role -- checkable because the role is (now confirmed) in this
             * manifest. */
            if (rb->inherit_false && !rb->resource_key) {
                snprintf(msg, sizeof msg,
                         "\"%s\" binds role \"%s\" with inherit:false and no resource -- "
                         "there is no resource to stop at", subj->key, rb->role_key);
                refuse(err, msg);
                return AXIAM_ERR_NETWORK;
            }
            if (rb->inherit_false && role->is_global) {
                snprintf(msg, sizeof msg,
                         "\"%s\" binds global role \"%s\" with inherit:false -- a global "
                         "role applies everywhere by definition", subj->key, rb->role_key);
                refuse(err, msg);
                return AXIAM_ERR_NETWORK;
            }
        }
    }

    return validate_network(manifest, err);
}

/* ---------------------------------------------------------------- */
/* Derived ordering                                                 */
/* ---------------------------------------------------------------- */

/* Depth of an entity's dependency chain -- a parent sorts before its child. */
static int depth_of(const axiam_mgmt_manifest_t *m, const axiam_mgmt_manifest_entity_t *e) {
    int depth = 0;
    for (size_t guard = 0; e && e->depends_on && guard <= m->count; guard++) {
        const axiam_mgmt_manifest_entity_t *parent = find_kind(m, e->kind, e->depends_on);
        if (!parent) break;
        depth++;
        e = parent;
    }
    return depth;
}

/*
 * Order: by kind, then by dependency depth, then by KEY.
 *
 * The final tie-break on key is what makes a plan STABLE ACROSS RUNS (§27.6). Two
 * entities of the same kind with no dependency between them have no natural order, and
 * without a deterministic tie-break they would come out in whatever order the caller
 * happened to declare them -- making every plan diff unreadable.
 */
static void order_entities(const axiam_mgmt_manifest_t *m, const axiam_mgmt_manifest_entity_t **out) {
    for (size_t i = 0; i < m->count; i++) out[i] = &m->entities[i];

    for (size_t i = 1; i < m->count; i++) {
        const axiam_mgmt_manifest_entity_t *key = out[i];
        int key_depth = depth_of(m, key);
        size_t j = i;
        while (j > 0) {
            const axiam_mgmt_manifest_entity_t *prev = out[j - 1];
            int prev_depth = depth_of(m, prev);
            int after = (prev->kind > key->kind)
                        || (prev->kind == key->kind && prev_depth > key_depth)
                        || (prev->kind == key->kind && prev_depth == key_depth
                            && strcmp(prev->key, key->key) > 0);
            if (!after) break;
            out[j] = out[j - 1];
            j--;
        }
        out[j] = key;
    }
}

/* ---------------------------------------------------------------- */
/* Reading current state                                            */
/* ---------------------------------------------------------------- */

/* One existing object: the name the manifest matches on, and the id an update needs.
 * `metadata` is populated for a RESOURCE row only (its wire `metadata`, raw JSON text);
 * NULL for every other kind. */
typedef struct {
    char *name;
    char *id;
    char *description;
    char *metadata;
    char *parent_id; /* resources only; NULL for a root */
} existing_t;

typedef struct {
    existing_t *rows;
    size_t count;
} existing_set_t;

static void existing_free(existing_set_t *set) {
    if (!set) return;
    for (size_t i = 0; i < set->count; i++) {
        free(set->rows[i].name);
        free(set->rows[i].id);
        free(set->rows[i].description);
        free(set->rows[i].metadata);
        free(set->rows[i].parent_id);
    }
    free(set->rows);
    set->rows = NULL;
    set->count = 0;
}

static const existing_t *existing_find(const existing_set_t *set, const char *name) {
    if (!name) return NULL;
    for (size_t i = 0; i < set->count; i++) {
        if (set->rows[i].name && strcmp(set->rows[i].name, name) == 0) return &set->rows[i];
    }
    return NULL;
}

/* As existing_find(), but also reports whether MORE THAN ONE row matches --
 * CONTRACT.md §27.6.1 item 3: a service account's only unique index is `client_id`, so
 * a tenant can hold two accounts with one name, and plan() MUST fail before any write
 * rather than pick one. */
static const existing_t *existing_find_checked(const existing_set_t *set, const char *name,
                                               int *out_ambiguous) {
    const existing_t *found = NULL;
    size_t matches = 0;
    if (name) {
        for (size_t i = 0; i < set->count; i++) {
            if (set->rows[i].name && strcmp(set->rows[i].name, name) == 0) {
                if (!found) found = &set->rows[i];
                matches++;
            }
        }
    }
    if (out_ambiguous) *out_ambiguous = matches > 1;
    return found;
}

static int existing_push(existing_set_t *set, const char *name, const char *id,
                         const char *description, const char *metadata) {
    existing_t *grown = (existing_t *) realloc(set->rows, (set->count + 1) * sizeof(existing_t));
    if (!grown) return -1;
    set->rows = grown;
    set->rows[set->count].name = axiam_strdup0(name);
    set->rows[set->count].id = axiam_strdup0(id);
    set->rows[set->count].description = axiam_strdup0(description);
    set->rows[set->count].metadata = axiam_strdup0(metadata);
    set->rows[set->count].parent_id = NULL;
    set->count++;
    return 0;
}

/* The resource of this name under `parent_id` (NULL: a root), and how many there are. */
static const existing_t *resource_find(const existing_set_t *set, const char *name,
                                       const char *parent_id, size_t *matches) {
    const existing_t *found = NULL;
    *matches = 0;
    for (size_t i = 0; name && i < set->count; i++) {
        const char *theirs = set->rows[i].parent_id;
        if (!set->rows[i].name || strcmp(set->rows[i].name, name) != 0) continue;
        if (parent_id ? (!theirs || strcmp(theirs, parent_id) != 0) : (theirs && theirs[0]))
            continue;
        if (!found) found = &set->rows[i];
        (*matches)++;
    }
    return found;
}

/*
 * A plan reads a list to its end: an object on a later page must not be planned as a Create, and
 * a partial read must not become a plan. The next page starts after what was RECEIVED, since a
 * server may send less than was asked for; the list ends on an empty page, or once the server's
 * `total` has been read. A page holding nothing new is an error.
 */
static axiam_error_kind_t no_progress(axiam_error_t *err) {
    axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                    "manifest: reading the current state made no progress: a page repeats what "
                    "was read before");
    return AXIAM_ERR_NETWORK;
}

static axiam_error_kind_t scan_oom(axiam_error_t *err) {
    axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "manifest: out of memory");
    return AXIAM_ERR_NETWORK;
}

static int existing_holds(const existing_set_t *set, const char *id) {
    for (size_t i = 0; id && i < set->count; i++)
        if (set->rows[i].id && strcmp(set->rows[i].id, id) == 0) return 1;
    return 0;
}

/* Reads every page of one list into `out`; NAME, DESCRIPTION, METADATA and PARENT are
 * expressions over the item `p->items[i]`. */
#define SCAN_EXISTING(TYPE, LIST, NAME, DESCRIPTION, METADATA, PARENT)                             \
    do {                                                                                           \
        long read = 0;                                                                             \
        for (int more = 1; more;) {                                                                \
            axiam_mgmt_page_req_t page = { read, SCAN_LIMIT };                                     \
            TYPE##_t *p = NULL;                                                                    \
            rc = LIST(c, &page, &p, err);                                                          \
            if (rc != AXIAM_OK || !p) { TYPE##_free(p); break; }                                   \
            size_t added = 0;                                                                      \
            for (size_t i = 0; rc == AXIAM_OK && i < p->count; i++) {                              \
                if (!p->items[i] || existing_holds(out, p->items[i]->id)) continue;                \
                const char *parent = PARENT;                                                       \
                if (existing_push(out, NAME, p->items[i]->id, DESCRIPTION, METADATA) != 0) {       \
                    rc = scan_oom(err);                                                            \
                    break;                                                                         \
                }                                                                                  \
                out->rows[out->count - 1].parent_id = axiam_strdup0(parent);                       \
                added++;                                                                           \
            }                                                                                      \
            read += (long) p->count;                                                               \
            more = p->count != 0 && !(p->total > 0 && read >= p->total);                           \
            if (rc == AXIAM_OK && p->count != 0 && !added) rc = no_progress(err);                  \
            if (rc != AXIAM_OK) more = 0;                                                          \
            TYPE##_free(p);                                                                        \
        }                                                                                          \
    } while (0)

/* Read the tenant's current state for one kind. Only the kinds a manifest mentions are
 * scanned: a manifest declaring two permissions has no business listing every group in
 * the tenant, and on a large tenant that is one request instead of dozens. */
static axiam_error_kind_t read_existing(axiam_client_t *c, axiam_mgmt_manifest_kind_t kind,
                                        existing_set_t *out, axiam_error_t *err) {
    axiam_error_kind_t rc = AXIAM_OK;

    memset(out, 0, sizeof *out);

    if (kind == AXIAM_MGMT_MANIFEST_RESOURCE) {
        SCAN_EXISTING(axiam_mgmt_resource_page, axiam_resources_list, p->items[i]->name, NULL,
                      p->items[i]->metadata, p->items[i]->parent_id);
    } else if (kind == AXIAM_MGMT_MANIFEST_PERMISSION) {
        SCAN_EXISTING(axiam_mgmt_permission_page, axiam_permissions_list, p->items[i]->action,
                      p->items[i]->description, NULL, NULL);
    } else if (kind == AXIAM_MGMT_MANIFEST_ROLE) {
        SCAN_EXISTING(axiam_mgmt_role_page, axiam_roles_list, p->items[i]->name, p->items[i]->description, NULL,
                      NULL);
    } else if (kind == AXIAM_MGMT_MANIFEST_GROUP) {
        SCAN_EXISTING(axiam_mgmt_group_page, axiam_groups_list, p->items[i]->name,
                      p->items[i]->description, NULL, NULL);
    } else {
        /* AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT (contract 1.51, §27.6.1). `name` is NOT
         * unique server-side (only `client_id` is indexed), so this set can legitimately
         * hold more than one row with the same name -- existing_find_checked() is what
         * plan() uses to detect that rather than existing_find(), which would silently
         * pick the first. */
        SCAN_EXISTING(axiam_mgmt_service_account_response_page, axiam_service_accounts_list,
                      p->items[i]->name, p->items[i]->description, NULL, NULL);
    }

    if (rc != AXIAM_OK) existing_free(out);
    return rc;
}

/* The name a declaration is matched against: a permission is known by its action, and
 * everything else by its name. */
static const char *match_name(const axiam_mgmt_manifest_entity_t *e) {
    return e->kind == AXIAM_MGMT_MANIFEST_PERMISSION ? e->action : e->name;
}

/* ---------------------------------------------------------------- */
/* Plan                                                             */
/* ---------------------------------------------------------------- */

void axiam_mgmt_plan_free(axiam_mgmt_plan_t *plan) {
    if (!plan) return;
    for (size_t i = 0; i < plan->count; i++) free(plan->changes[i].id);
    free(plan->changes);
    for (size_t i = 0; i < plan->binding_count; i++) {
        /* A REMOVE has no declaration to point at; its binding is the plan's own. */
        if (plan->bindings[i].action == AXIAM_MGMT_BINDING_REMOVE)
            free((void *)plan->bindings[i].binding);
        free(plan->bindings[i].old_resource_id);
        if (plan->bindings[i].old_tenant_scope) {
            for (size_t t = 0; t < plan->bindings[i].old_tenant_scope_count; t++)
                free(plan->bindings[i].old_tenant_scope[t]);
            free(plan->bindings[i].old_tenant_scope);
        }
    }
    free(plan->bindings);
    for (size_t i = 0; i < plan->network_count; i++) {
        axiam_mgmt_planned_network_t *n = &plan->network[i];
        axiam_mgmt_network_policy_response_free(n->read_policy);
        /* A PROFILE item's read_segment only BORROWS the one its SEGMENT item owns. */
        if (n->item == AXIAM_MGMT_NETWORK_SEGMENT) axiam_mgmt_network_segment_response_free(n->read_segment);
        axiam_mgmt_network_reply_profile_free(n->read_profile);
        free(n->applied_segment_id);
    }
    free(plan->network);
    free(plan);
}

void axiam_mgmt_apply_report_dispose(axiam_mgmt_apply_report_t *report) {
    if (!report) return;
    for (size_t i = 0; i < report->created_secrets_count; i++) {
        free(report->created_secrets[i].key);
        axiam_sensitive_free(report->created_secrets[i].client_secret);
    }
    free(report->created_secrets);
    report->created_secrets = NULL;
    report->created_secrets_count = 0;
}

/* Manifest-local key -> resolved server id, read from an in-progress plan/apply.
 * Returns NULL when the entity was not found (a validation bug, since every reference
 * is checked before plan() runs) OR when it is about to be CREATED and has no id yet. */
static const char *resolved_id_for_key(const axiam_mgmt_plan_t *plan,
                                       axiam_mgmt_manifest_kind_t kind, const char *key) {
    if (!key) return NULL;
    for (size_t i = 0; i < plan->count; i++) {
        if (plan->changes[i].entity->kind == kind && plan->changes[i].entity->key &&
            strcmp(plan->changes[i].entity->key, key) == 0)
            return plan->changes[i].id;
    }
    return NULL;
}

static axiam_error_kind_t read_subject_bindings(axiam_client_t *c,
                                                axiam_mgmt_manifest_kind_t kind,
                                                const char *subject_id,
                                                axiam_mgmt_role_assignment_list_t **out,
                                                axiam_error_t *err) {
    if (kind == AXIAM_MGMT_MANIFEST_GROUP) return axiam_groups_list_roles(c, subject_id, out, err);
    return axiam_service_accounts_list_roles(c, subject_id, out, err);
}

static const char *assignment_resource(const axiam_mgmt_role_assignment_t *a) {
    return a->resource_id && a->resource_id[0] ? a->resource_id : NULL;
}

/* The server's `inherit` is optional and true when absent. */
static int assignment_inherit(const axiam_mgmt_role_assignment_t *a) {
    return a->has_inherit ? a->inherit != 0 : 1;
}

static int scope_contains(const axiam_mgmt_role_assignment_t *a, const char *tenant) {
    for (size_t i = 0; i < a->tenant_scope_count; i++)
        if (a->tenant_scope[i] && tenant && strcmp(a->tenant_scope[i], tenant) == 0) return 1;
    return 0;
}

/* Two `tenant_scope`s are the same when both are absent or name the same SET of tenants. A held
 * `[]` is not an absent one (as in the Java and Kotlin SDKs). */
static int same_tenant_scope(const axiam_mgmt_role_assignment_t *a,
                             const axiam_mgmt_role_assignment_t *b) {
    if (!a->tenant_scope || !b->tenant_scope) return a->tenant_scope == b->tenant_scope;
    for (size_t i = 0; i < a->tenant_scope_count; i++)
        if (!scope_contains(b, a->tenant_scope[i])) return 0;
    for (size_t i = 0; i < b->tenant_scope_count; i++)
        if (!scope_contains(a, b->tenant_scope[i])) return 0;
    return 1;
}

/* Whether a new assignment can carry this one's `tenant_scope`. An empty one cannot be sent
 * (§5.2.3 rule 1), and an item that is no string is NULL here; left out, either would give the
 * role every tenant it reaches. */
static int scope_is_carriable(const axiam_mgmt_role_assignment_t *a) {
    if (!a->tenant_scope) return 1;
    for (size_t i = 0; i < a->tenant_scope_count; i++)
        if (!a->tenant_scope[i]) return 0;
    return a->tenant_scope_count > 0;
}

/* Record what the server holds in a plan entry. Returns 0 on success; a scope that cannot be
 * copied must fail the plan, because dropping it would widen the account's reach. */
static int keep_tenant_scope(axiam_mgmt_planned_binding_t *pb,
                             const axiam_mgmt_role_assignment_t *a) {
    if (a->tenant_scope_count == 0) return 0;
    pb->old_tenant_scope = (char **)calloc(a->tenant_scope_count, sizeof(char *));
    if (!pb->old_tenant_scope) return -1;
    pb->old_tenant_scope_count = a->tenant_scope_count;
    for (size_t t = 0; t < a->tenant_scope_count; t++) {
        pb->old_tenant_scope[t] = axiam_strdup0(a->tenant_scope[t]);
        if (a->tenant_scope[t] && !pb->old_tenant_scope[t]) return -1;
    }
    return 0;
}

/* The next plan entry, zeroed and already counted, or NULL. */
static axiam_mgmt_planned_binding_t *next_binding(axiam_mgmt_plan_t *plan,
                                                  const axiam_mgmt_manifest_entity_t *subj,
                                                  const axiam_mgmt_role_binding_t *rb,
                                                  axiam_mgmt_binding_change_action_t action) {
    axiam_mgmt_planned_binding_t *grown = (axiam_mgmt_planned_binding_t *)realloc(
            plan->bindings, (plan->binding_count + 1) * sizeof(*grown));
    if (!grown) return NULL;
    plan->bindings = grown;
    axiam_mgmt_planned_binding_t *pb = &grown[plan->binding_count++];
    memset(pb, 0, sizeof *pb);
    pb->subject = subj;
    pb->binding = rb;
    pb->action = action;
    if (action != AXIAM_MGMT_BINDING_NOCHANGE) plan->binding_pending++;
    return pb;
}

/* The manifest-local key of the resource with server id `id`, or NULL. */
static const char *resource_key_for_id(const axiam_mgmt_plan_t *plan, const char *id) {
    for (size_t i = 0; i < plan->count; i++)
        if (plan->changes[i].entity->kind == AXIAM_MGMT_MANIFEST_RESOURCE &&
            plan->changes[i].id && strcmp(plan->changes[i].id, id) == 0)
            return plan->changes[i].entity->key;
    return NULL;
}

/* Tenant-wide first, then ascending resource id, so that a plan is stable (rule 8). */
static int by_scope(const void *a, const void *b) {
    const char *x = assignment_resource(*(const axiam_mgmt_role_assignment_t *const *)a);
    const char *y = assignment_resource(*(const axiam_mgmt_role_assignment_t *const *)b);
    if (!x || !y) return (x != NULL) - (y != NULL);
    return strcmp(x, y);
}

/*
 * §27.6.1, one subject and one role: the scopes the manifest lists against ALL the subject's
 * direct assignments of that role, keyed on (subject, role, resource). Entries come out
 * Create, Update, NoChange, Remove -- the order apply() runs them in, so that a new assignment
 * is made before an old one goes.
 */
static axiam_error_kind_t plan_role(axiam_mgmt_plan_t *plan,
                                    const axiam_mgmt_manifest_entity_t *subj,
                                    const char *role_key, const char *role_name,
                                    const axiam_mgmt_role_assignment_list_t *list,
                                    axiam_error_t *err) {
    size_t total = list ? list->count : 0, n_held = 0;
    const axiam_mgmt_role_assignment_t **held =
            (const axiam_mgmt_role_assignment_t **)calloc(total + 1, sizeof(*held));
    const axiam_mgmt_role_assignment_t **match = (const axiam_mgmt_role_assignment_t **)
            calloc(subj->roles_count + 1, sizeof(*match));
    unsigned char *listed = (unsigned char *)calloc(total + 1, 1);
    axiam_error_kind_t rc = AXIAM_ERR_NETWORK;
    if (!held || !match || !listed) goto oom;

    for (size_t i = 0; i < total; i++) {
        const axiam_mgmt_role_assignment_t *a = list->items[i];
        if (a && a->role && a->role->name && role_name && strcmp(a->role->name, role_name) == 0)
            held[n_held++] = a;
    }
    if (n_held > 1) qsort(held, n_held, sizeof(*held), by_scope);

    int creates = 0;
    for (size_t b = 0; b < subj->roles_count; b++) {
        const axiam_mgmt_role_binding_t *rb = &subj->roles[b];
        if (strcmp(rb->role_key, role_key) != 0) continue;
        /* A resource that does not exist yet has no id and matches nothing. */
        const char *id = rb->resource_key ? resolved_id_for_key(plan, AXIAM_MGMT_MANIFEST_RESOURCE, rb->resource_key) : NULL;
        for (size_t i = 0; i < n_held && !match[b]; i++) {
            const char *scope = assignment_resource(held[i]);
            if (rb->resource_key ? (id && scope && strcmp(scope, id) == 0) : !scope) {
                match[b] = held[i];
                listed[i] = 1;
            }
        }
        if (!match[b]) creates = 1;
    }

    /* A Create for a role already held carries the common tenant_scope of every direct
     * assignment of it; with no common one there is no right value. */
    for (size_t i = 1; creates && i < n_held; i++) {
        if (!same_tenant_scope(held[0], held[i])) {
            char msg[256];
            snprintf(msg, sizeof msg,
                     "\"%s\" holds role \"%s\" with differing tenant_scope, so a new "
                     "assignment has none to carry; make it with roles.assign_to_*",
                     subj->key, role_key);
            refuse(err, msg);
            goto done;
        }
    }

    static const axiam_mgmt_binding_change_action_t ORDER[] = {
        AXIAM_MGMT_BINDING_CREATE, AXIAM_MGMT_BINDING_UPDATE, AXIAM_MGMT_BINDING_NOCHANGE };
    for (size_t pass = 0; pass < 3; pass++) {
        for (size_t b = 0; b < subj->roles_count; b++) {
            const axiam_mgmt_role_binding_t *rb = &subj->roles[b];
            if (strcmp(rb->role_key, role_key) != 0) continue;
            const axiam_mgmt_role_assignment_t *a = match[b];
            axiam_mgmt_binding_change_action_t action =
                    !a ? AXIAM_MGMT_BINDING_CREATE
                    : assignment_inherit(a) != !rb->inherit_false ? AXIAM_MGMT_BINDING_UPDATE
                    : AXIAM_MGMT_BINDING_NOCHANGE;
            if (action != ORDER[pass]) continue;
            /* The assignment whose tenant_scope a write carries. */
            const axiam_mgmt_role_assignment_t *from =
                    action == AXIAM_MGMT_BINDING_CREATE ? held[0]
                    : action == AXIAM_MGMT_BINDING_UPDATE ? a : NULL;
            if (from && !scope_is_carriable(from)) {
                char msg[256];
                snprintf(msg, sizeof msg,
                         "\"%s\" holds role \"%s\" with a tenant_scope that cannot be carried to a "
                         "new assignment; remove or replace that assignment first",
                         subj->key, role_key);
                refuse(err, msg);
                goto done;
            }
            axiam_mgmt_planned_binding_t *pb = next_binding(plan, subj, rb, action);
            if (!pb) goto oom;
            if (from && keep_tenant_scope(pb, from) != 0) goto oom;
            if (action == AXIAM_MGMT_BINDING_UPDATE) {
                pb->old_inherit = assignment_inherit(a);
                if (assignment_resource(a)) {
                    pb->old_resource_id = axiam_strdup0(a->resource_id);
                    if (!pb->old_resource_id) goto oom;
                }
            }
        }
    }

    for (size_t i = 0; i < n_held; i++) {
        if (listed[i]) continue;
        const char *scope = assignment_resource(held[i]);
        axiam_mgmt_role_binding_t *rb = (axiam_mgmt_role_binding_t *)calloc(1, sizeof(*rb));
        axiam_mgmt_planned_binding_t *pb =
                rb ? next_binding(plan, subj, rb, AXIAM_MGMT_BINDING_REMOVE) : NULL;
        if (!pb) {
            free(rb);
            goto oom;
        }
        rb->role_key = role_key;
        rb->resource_key = scope ? resource_key_for_id(plan, scope) : NULL;
        rb->inherit_false = !assignment_inherit(held[i]);
        pb->old_inherit = assignment_inherit(held[i]);
        if (scope) {
            pb->old_resource_id = axiam_strdup0(scope);
            if (!pb->old_resource_id) goto oom;
        }
        if (keep_tenant_scope(pb, held[i]) != 0) goto oom;
    }
    rc = AXIAM_OK;
    goto done;
oom:
    axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "manifest: out of memory");
done:
    free(held);
    free(match);
    free(listed);
    return rc;
}

/* JSON value equality of a resource's metadata (§27.6.1 item 1): `declared == NULL`
 * means the manifest is silent about it, which is never drift (rule 3). Anything that
 * fails to parse on either side is treated as drift rather than silently skipped --
 * fail toward reporting a change, not toward missing one. */
static int metadata_differs(const char *declared, const char *server) {
    if (!declared) return 0;
    cJSON *a = cJSON_Parse(declared);
    cJSON *b = server ? cJSON_Parse(server) : NULL;
    int eq = a && b && cJSON_Compare(a, b, 1);
    cJSON_Delete(a);
    cJSON_Delete(b);
    return !eq;
}

static axiam_error_kind_t plan_network(axiam_client_t *c, const axiam_mgmt_manifest_t *m,
                                       axiam_mgmt_plan_t *plan, axiam_error_t *err);

static axiam_error_kind_t plan_pinned(axiam_client_t *c, const axiam_mgmt_manifest_t *manifest,
                                   axiam_mgmt_plan_t **out, axiam_error_t *err) {
    if (out) *out = NULL;

    axiam_error_kind_t rc = axiam_mgmt_manifest_validate(manifest, err);
    if (rc != AXIAM_OK) return rc;

    const axiam_mgmt_manifest_entity_t **ordered =
        (const axiam_mgmt_manifest_entity_t **) calloc(manifest->count ? manifest->count : 1,
                                                       sizeof(*ordered));
    if (!ordered) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "manifest: out of memory");
        return AXIAM_ERR_NETWORK;
    }
    order_entities(manifest, ordered);

    axiam_mgmt_plan_t *plan = (axiam_mgmt_plan_t *) calloc(1, sizeof(*plan));
    if (!plan) { free(ordered); axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "manifest: out of memory"); return AXIAM_ERR_NETWORK; }
    plan->changes = (axiam_mgmt_planned_change_t *) calloc(manifest->count ? manifest->count : 1,
                                                           sizeof(*plan->changes));
    if (!plan->changes) { free(plan); free(ordered); axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "manifest: out of memory"); return AXIAM_ERR_NETWORK; }

    /* Cache one read per KIND, not one per entity: ten roles is one list call. Five
     * kinds since contract 1.51's AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT. */
    #define AXIAM_MGMT_MANIFEST_KIND_COUNT 5
    existing_set_t cache[AXIAM_MGMT_MANIFEST_KIND_COUNT];
    int loaded[AXIAM_MGMT_MANIFEST_KIND_COUNT] = { 0 };
    memset(cache, 0, sizeof cache);

    for (size_t i = 0; i < manifest->count; i++) {
        const axiam_mgmt_manifest_entity_t *e = ordered[i];
        if (!loaded[e->kind]) {
            rc = read_existing(c, e->kind, &cache[e->kind], err);
            if (rc != AXIAM_OK) {
                for (int k = 0; k < AXIAM_MGMT_MANIFEST_KIND_COUNT; k++)
                    if (loaded[k]) existing_free(&cache[k]);
                axiam_mgmt_plan_free(plan);
                free(ordered);
                return rc;
            }
            loaded[e->kind] = 1;
        }

        const existing_t *found;
        if (e->kind == AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT) {
            int ambiguous = 0;
            found = existing_find_checked(&cache[e->kind], match_name(e), &ambiguous);
            if (ambiguous) {
                char msg[256];
                snprintf(msg, sizeof msg,
                         "\"%s\": more than one existing service account is named \"%s\" "
                         "-- name is not unique server-side (CONTRACT.md \xc2\xa7""27.6.1 "
                         "item 3); plan cannot pick one", e->key, match_name(e));
                refuse(err, msg);
                for (int k = 0; k < AXIAM_MGMT_MANIFEST_KIND_COUNT; k++)
                    if (loaded[k]) existing_free(&cache[k]);
                axiam_mgmt_plan_free(plan);
                free(ordered);
                return AXIAM_ERR_NETWORK;
            }
        } else if (e->kind == AXIAM_MGMT_MANIFEST_RESOURCE) {
            /* By name within the parent, which is planned already (parents come first). The
             * child of a parent that does not exist yet does not exist either. */
            const axiam_mgmt_manifest_entity_t *parent =
                find_kind(manifest, e->kind, e->depends_on);
            const char *parent_id = NULL;
            if (parent && parent->kind == e->kind)
                parent_id = resolved_id_for_key(plan, e->kind, e->depends_on);
            size_t matches = 0;
            found = (parent && parent->kind == e->kind && !parent_id)
                        ? NULL
                        : resource_find(&cache[e->kind], e->name, parent_id, &matches);
            if (matches > 1) {
                char msg[256];
                snprintf(msg, sizeof msg,
                         "\"%s\": the server holds more than one resource named \"%s\" under "
                         "its parent; plan cannot pick one (CONTRACT.md \xc2\xa7""27.6 rule 2)",
                         e->key, e->name);
                refuse(err, msg);
                for (int k = 0; k < AXIAM_MGMT_MANIFEST_KIND_COUNT; k++)
                    if (loaded[k]) existing_free(&cache[k]);
                axiam_mgmt_plan_free(plan);
                free(ordered);
                return AXIAM_ERR_NETWORK;
            }
        } else {
            found = existing_find(&cache[e->kind], match_name(e));
        }

        plan->changes[i].entity = e;
        if (!found) {
            plan->changes[i].action = AXIAM_MGMT_CHANGE_CREATE;
            plan->pending++;
        } else {
            /* Compare ONLY what the manifest names. A server object carries plenty a
             * manifest says nothing about, and treating that as drift would make every
             * plan report a change and every apply overwrite work nobody claimed.
             * §27.6.1 item 1: a resource's metadata drifts on JSON VALUE equality of
             * the whole object, never a key-by-key merge. */
            /* The server stores no description for a resource, so none is compared:
             * it would never converge (§27.6 rule 6). */
            int drifted = (e->kind != AXIAM_MGMT_MANIFEST_RESOURCE && e->description
                           && (!found->description
                               || strcmp(e->description, found->description) != 0))
                        || (e->kind == AXIAM_MGMT_MANIFEST_RESOURCE
                            && metadata_differs(e->metadata_json, found->metadata));
            plan->changes[i].action = drifted ? AXIAM_MGMT_CHANGE_UPDATE
                                              : AXIAM_MGMT_CHANGE_UNCHANGED;
            plan->changes[i].id = axiam_strdup0(found->id);
            if (drifted) plan->pending++;
        }
        plan->count++;
    }

    /*
     * §27.6.1 role bindings, planned in TWO passes (groups, then service accounts) so
     * plan->bindings[] comes out grouped by subject kind -- axiam_mgmt_apply() finds the
     * group/service-account split with one linear scan rather than needing bindings
     * sorted some other way. Each binding needs the SUBJECT's id, which a just-planned
     * CREATE does not have yet (resolved_id_for_key() returns NULL for one): such a
     * subject has no existing bindings to diff against either, so every one of its
     * declared bindings is simply a CREATE.
     */
    const axiam_mgmt_manifest_kind_t subject_kinds[2] = {
        AXIAM_MGMT_MANIFEST_GROUP, AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT
    };
    for (int sk = 0; sk < 2; sk++) {
        for (size_t i = 0; i < manifest->count; i++) {
            const axiam_mgmt_manifest_entity_t *subj = &manifest->entities[i];
            if (subj->kind != subject_kinds[sk] || subj->roles_count == 0) continue;

            const char *subject_id = resolved_id_for_key(plan, subj->kind, subj->key);
            axiam_mgmt_role_assignment_list_t *held = NULL;
            if (subject_id)
                rc = read_subject_bindings(c, subj->kind, subject_id, &held, err);

            /* One role at a time, in the order the subject first names them. */
            for (size_t b = 0; rc == AXIAM_OK && b < subj->roles_count; b++) {
                const char *role_key = subj->roles[b].role_key;
                size_t first = 0;
                while (strcmp(subj->roles[first].role_key, role_key) != 0) first++;
                if (first != b) continue;
                const axiam_mgmt_manifest_entity_t *role =
                    find_kind(manifest, AXIAM_MGMT_MANIFEST_ROLE, role_key);
                rc = plan_role(plan, subj, role_key, role ? role->name : NULL, held, err);
            }
            axiam_mgmt_role_assignment_list_free(held);
            if (rc != AXIAM_OK) {
                for (int k = 0; k < AXIAM_MGMT_MANIFEST_KIND_COUNT; k++)
                    if (loaded[k]) existing_free(&cache[k]);
                free(ordered);
                axiam_mgmt_plan_free(plan);
                return rc;
            }
        }
    }

    /* Contract 1.62, §27.6.2: the `network` namespace is planned last, after everything
     * above, so a manifest without a `network` section plans exactly as it did before. */
    rc = plan_network(c, manifest, plan, err);
    if (rc != AXIAM_OK) {
        for (int k = 0; k < AXIAM_MGMT_MANIFEST_KIND_COUNT; k++)
            if (loaded[k]) existing_free(&cache[k]);
        free(ordered);
        axiam_mgmt_plan_free(plan);
        return rc;
    }

    for (int k = 0; k < AXIAM_MGMT_MANIFEST_KIND_COUNT; k++)
        if (loaded[k]) existing_free(&cache[k]);
    free(ordered);
    #undef AXIAM_MGMT_MANIFEST_KIND_COUNT

    if (out) *out = plan;
    else axiam_mgmt_plan_free(plan);
    return AXIAM_OK;
}

axiam_error_kind_t axiam_mgmt_plan(axiam_client_t *c, const axiam_mgmt_manifest_t *manifest,
                                   axiam_mgmt_plan_t **out, axiam_error_t *err) {
    /* §9 rule 10: one operation of many requests, all under one session. */
    axiam_mgmt_pin_t previous = axiam_mgmt_pin_begin(c);
    axiam_error_kind_t rc = plan_pinned(c, manifest, out, err);
    axiam_mgmt_pin_end(previous);
    return rc;
}

/* ---------------------------------------------------------------- */
/* The `network` namespace -- plan (CONTRACT.md §27.6.2 item 3)      */
/* ---------------------------------------------------------------- */

static int same_text(const char *a, const char *b) { return a && b && strcmp(a, b) == 0; }

static int contains_text(const char *const *list, size_t n, const char *text) {
    for (size_t i = 0; i < n; i++)
        if (same_text(list[i], text)) return 1;
    return 0;
}

/* `filter_ids` is compared as a SET: the same names in another order are NoChange, and
 * names compare as exact strings (§27.6.2 item 3). Containment both ways, so a name the
 * read has and the manifest does not is drift too. */
static int filter_ids_differ(const axiam_mgmt_network_segment_spec_t *spec,
                             const axiam_mgmt_network_segment_response_t *read) {
    const char *const *theirs = (const char *const *) read->filter_ids;
    for (size_t i = 0; i < spec->filter_ids_count; i++)
        if (!contains_text(theirs, read->filter_ids_count, spec->filter_ids[i])) return 1;
    for (size_t i = 0; i < read->filter_ids_count; i++)
        if (!contains_text(spec->filter_ids, spec->filter_ids_count, read->filter_ids[i])) return 1;
    return 0;
}

/* Every stated member against the value AS THE READ RETURNS IT (item 3, "judged on the
 * read"); silence is never drift, and `kind`, `site` and `name` are the key. */
static int segment_differs(const axiam_mgmt_network_segment_spec_t *spec,
                           const axiam_mgmt_network_segment_response_t *read) {
    if (spec->vlan_id != read->vlan_id) return 1;
    if (spec->rank_state == AXIAM_MGMT_FIELD_SET && (!read->has_rank || read->rank != spec->rank)) return 1;
    if (spec->rank_state == AXIAM_MGMT_FIELD_NULL && read->has_rank) return 1;
    if (spec->filter_ids && filter_ids_differ(spec, read)) return 1;
    if (spec->enabled_state == AXIAM_MGMT_FIELD_SET && (spec->enabled != 0) != (read->enabled != 0)) return 1;
    return 0;
}

/* `read` is the EFFECTIVE profile (§36.2): a stated `session_timeout_secs` is compared with
 * the clamped value, so one equal to the cap is NoChange and one above it is an Update --
 * which apply sends, and the server refuses (§36.3 rule 1, H3). */
static int profile_differs(const axiam_mgmt_network_profile_spec_t *spec,
                           const axiam_mgmt_network_reply_profile_t *read) {
    if (spec->session_timeout_secs != read->session_timeout_secs) return 1;
    if (spec->termination_action &&
        !same_text(spec->termination_action,
                   axiam_mgmt_radius_termination_action_to_wire(read->termination_action))) return 1;
    if (spec->idle_timeout_state == AXIAM_MGMT_FIELD_SET &&
        (!read->has_idle_timeout_secs || read->idle_timeout_secs != spec->idle_timeout_secs)) return 1;
    if (spec->idle_timeout_state == AXIAM_MGMT_FIELD_NULL && read->has_idle_timeout_secs) return 1;
    if (spec->filter_id_state == AXIAM_MGMT_FIELD_SET && !same_text(spec->filter_id, read->filter_id)) return 1;
    if (spec->filter_id_state == AXIAM_MGMT_FIELD_NULL && read->filter_id) return 1;
    if (spec->service_type_state == AXIAM_MGMT_FIELD_SET &&
        (!read->has_service_type ||
         !same_text(spec->service_type, axiam_mgmt_radius_service_type_to_wire(read->service_type)))) return 1;
    if (spec->service_type_state == AXIAM_MGMT_FIELD_NULL && read->has_service_type) return 1;
    return 0;
}

/* Segments in KEY order, so a plan is stable across runs (§27.6 rule 8). */
static void order_segment_specs(const axiam_mgmt_manifest_t *m,
                                const axiam_mgmt_network_segment_spec_t **out) {
    for (size_t i = 0; i < m->network_segments_count; i++) {
        const axiam_mgmt_network_segment_spec_t *key = &m->network_segments[i];
        size_t j = i;
        while (j > 0 && strcmp(out[j - 1]->key, key->key) > 0) {
            out[j] = out[j - 1];
            j--;
        }
        out[j] = key;
    }
}

static const axiam_mgmt_network_profile_spec_t *profile_spec_for(const axiam_mgmt_manifest_t *m,
                                                                 const char *segment_key) {
    for (size_t i = 0; i < m->network_profiles_count; i++)
        if (same_text(m->network_profiles[i].segment, segment_key)) return &m->network_profiles[i];
    return NULL;
}

static axiam_error_kind_t oom(axiam_error_t *err) {
    /* Not a refusal of the manifest: no HTTP status, so cause 0 like every other allocation failure. */
    axiam_error_set(err, AXIAM_ERR_NETWORK, 0, "manifest: out of memory");
    return AXIAM_ERR_NETWORK;
}

/* Reads every page of a network list into one page, each row once (by ID). These two walk to
 * the first empty page (§27.4 rule 4), whatever the server's `total` says. */
#define SCAN_NETWORK(NAME, KEY, FETCH)                                                          \
    static axiam_error_kind_t NAME(axiam_client_t *c, axiam_mgmt_##KEY##_t **out,               \
                                   axiam_error_t *err) {                                        \
        axiam_mgmt_##KEY##_t *all = (axiam_mgmt_##KEY##_t *) calloc(1, sizeof(*all));           \
        axiam_error_kind_t rc = all ? AXIAM_OK : scan_oom(err);                                 \
        long read = 0;                                                                          \
        *out = NULL;                                                                            \
        for (int more = rc == AXIAM_OK; more;) {                                                \
            axiam_mgmt_page_req_t req = { read, SCAN_LIMIT, NULL };                             \
            axiam_mgmt_##KEY##_t *p = NULL;                                                     \
            rc = FETCH;                                                                         \
            if (rc != AXIAM_OK || !p) { axiam_mgmt_##KEY##_free(p); break; }                    \
            size_t received = p->count, added = 0;                                              \
            void *grown = received ? realloc(all->items, (all->count + received)                \
                                             * sizeof(*all->items))                             \
                                   : NULL;                                                      \
            if (received && !grown) rc = scan_oom(err);                                         \
            if (grown) all->items = grown;                                                      \
            for (size_t i = 0; rc == AXIAM_OK && i < received; i++) {                           \
                size_t k = 0;                                                                   \
                if (!p->items[i]) continue;                                                     \
                while (k < all->count && !same_text(all->items[k]->ID, p->items[i]->ID)) k++;    \
                if (k < all->count) continue;                                                   \
                all->items[all->count++] = p->items[i];                                         \
                p->items[i] = NULL;                                                             \
                added++;                                                                        \
            }                                                                                   \
            read += (long) received;                                                            \
            more = received != 0;                                                                                    \
            if (rc == AXIAM_OK && received && !added) rc = no_progress(err);                    \
            if (rc != AXIAM_OK) more = 0;                                                       \
            axiam_mgmt_##KEY##_free(p);                                                         \
        }                                                                                       \
        if (rc == AXIAM_OK) *out = all;                                                         \
        else axiam_mgmt_##KEY##_free(all);                                                      \
        return rc;                                                                              \
    }

#define ID id
SCAN_NETWORK(scan_segments, network_segment_response_page,
             axiam_network_list_segments(c, NULL, &req, &p, err))
#undef ID
#define ID segment_id
SCAN_NETWORK(scan_profiles, network_reply_profile_page,
             axiam_network_list_profiles(c, &req, &p, err))
#undef ID

/* The next free entry of `plan->network`, which holds `capacity` of them, counted and marked as
 * `item`; NULL when it is full. */
static axiam_mgmt_planned_network_t *next_network(axiam_mgmt_plan_t *plan, size_t capacity,
                                                  axiam_mgmt_network_item_t item) {
    if (plan->network_count >= capacity) return NULL;
    axiam_mgmt_planned_network_t *n = &plan->network[plan->network_count++];
    n->item = item;
    return n;
}

/*
 * Read the tenant's policy, segments and profiles -- `get_policy`, `list_segments` and
 * `list_profiles`, each segment and profile list walked to exhaustion (§27.4 rule 4) -- and
 * decide each stated object. GETs only (§27.6 rule 1). Order: the policy, the segments (key
 * order), the profiles (their segments' order) -- §27.6.2 item 2.
 */
static axiam_error_kind_t plan_network(axiam_client_t *c, const axiam_mgmt_manifest_t *m,
                                       axiam_mgmt_plan_t *plan, axiam_error_t *err) {
    size_t nseg = m->network_segments_count;
    size_t nprof = m->network_profiles_count;
    size_t total = (m->network_policy ? 1 : 0) + nseg + nprof;
    if (total == 0) return AXIAM_OK;

    plan->network = (axiam_mgmt_planned_network_t *) calloc(total, sizeof(*plan->network));
    if (!plan->network) return oom(err);

    axiam_error_kind_t rc;
    if (m->network_policy) {
        axiam_mgmt_network_policy_response_t *pol = NULL;
        rc = axiam_network_get_policy(c, &pol, err);
        if (rc != AXIAM_OK) return rc;
        axiam_mgmt_planned_network_t *n = &plan->network[plan->network_count++];
        n->item = AXIAM_MGMT_NETWORK_POLICY;
        n->policy_spec = m->network_policy;
        n->read_policy = pol;
        /* The policy always exists (the default, version 0, until the tenant first writes
         * one), so it is never a Create. */
        n->action = (pol->session_timeout_max_secs != m->network_policy->session_timeout_max_secs)
                    ? AXIAM_MGMT_CHANGE_UPDATE : AXIAM_MGMT_CHANGE_UNCHANGED;
        if (n->action != AXIAM_MGMT_CHANGE_UNCHANGED) plan->network_pending++;
    }

    if (nseg == 0) return AXIAM_OK; /* validate_network() refused a profile with no segment */

    axiam_mgmt_network_segment_response_page_t *segs = NULL;
    rc = scan_segments(c, &segs, err);
    if (rc != AXIAM_OK) return rc;

    axiam_mgmt_network_reply_profile_page_t *profs = NULL;
    if (nprof) {
        rc = scan_profiles(c, &profs, err);
        if (rc != AXIAM_OK) {
            axiam_mgmt_network_segment_response_page_free(segs);
            return rc;
        }
    }

    const axiam_mgmt_network_segment_spec_t **ordered =
        (const axiam_mgmt_network_segment_spec_t **) calloc(nseg, sizeof(*ordered));
    if (!ordered) {
        axiam_mgmt_network_segment_response_page_free(segs);
        axiam_mgmt_network_reply_profile_page_free(profs);
        return oom(err);
    }
    order_segment_specs(m, ordered);

    /* Segments. A matched read is TAKEN from the page (the page's slot is cleared), so it
     * outlives the page: an Update's body is built from it. */
    axiam_mgmt_planned_network_t *first_segment = &plan->network[plan->network_count];
    for (size_t i = 0; i < nseg; i++) {
        const axiam_mgmt_network_segment_spec_t *spec = ordered[i];
        axiam_mgmt_planned_network_t *n = next_network(plan, total, AXIAM_MGMT_NETWORK_SEGMENT);
        if (!n) {
            rc = refuse(err, "manifest: invalid network arguments");
            goto done;
        }
        axiam_mgmt_network_segment_response_t *found = NULL;
        for (size_t k = 0; segs && k < segs->count; k++) {
            axiam_mgmt_network_segment_response_t *r = segs->items[k];
            if (r && same_text(r->site_key, spec->site) && same_text(r->name, spec->name) &&
                same_text(axiam_mgmt_network_segment_kind_to_wire(r->kind), spec->kind)) {
                found = r;
                segs->items[k] = NULL;
                break;
            }
        }
        n->segment_spec = spec;
        n->read_segment = found;
        n->action = !found ? AXIAM_MGMT_CHANGE_CREATE
                           : segment_differs(spec, found) ? AXIAM_MGMT_CHANGE_UPDATE
                                                          : AXIAM_MGMT_CHANGE_UNCHANGED;
        if (n->action != AXIAM_MGMT_CHANGE_UNCHANGED) plan->network_pending++;
    }

    /* Profiles, in their segments' order, matched to the segment READ by `segment_id`. A
     * profile of a segment that does not exist yet is a Create without a read. */
    for (size_t i = 0; i < nseg; i++) {
        const axiam_mgmt_network_profile_spec_t *pspec = profile_spec_for(m, ordered[i]->key);
        if (!pspec) continue;
        const axiam_mgmt_planned_network_t *owner = &first_segment[i];
        axiam_mgmt_planned_network_t *n = next_network(plan, total, AXIAM_MGMT_NETWORK_PROFILE);
        if (!n) {
            rc = refuse(err, "manifest: invalid network arguments");
            goto done;
        }
        axiam_mgmt_network_reply_profile_t *found = NULL;
        for (size_t k = 0; owner->read_segment && profs && k < profs->count; k++) {
            axiam_mgmt_network_reply_profile_t *r = profs->items[k];
            if (r && same_text(r->segment_id, owner->read_segment->id)) {
                found = r;
                profs->items[k] = NULL;
                break;
            }
        }
        n->segment_spec = ordered[i];
        n->profile_spec = pspec;
        n->read_segment = owner->read_segment; /* borrowed: the SEGMENT item owns it */
        n->read_profile = found;
        n->action = !found ? AXIAM_MGMT_CHANGE_CREATE
                           : profile_differs(pspec, found) ? AXIAM_MGMT_CHANGE_UPDATE
                                                           : AXIAM_MGMT_CHANGE_UNCHANGED;
        if (n->action != AXIAM_MGMT_CHANGE_UNCHANGED) plan->network_pending++;

        /* §27.6.2 item 4: an Update never leaves out a member the read holds as a value this
         * SDK does not know -- the server would write its default over it. Unless the
         * manifest states the member, `plan` refuses (GETs only so far; no plan is returned). */
        if (n->action == AXIAM_MGMT_CHANGE_UPDATE) {
            const char *member = NULL;
            if (found->termination_action == AXIAM_MGMT_RADIUS_TERMINATION_ACTION_UNKNOWN &&
                !pspec->termination_action)
                member = "termination_action";
            else if (found->has_service_type && found->service_type == AXIAM_MGMT_RADIUS_SERVICE_TYPE_UNKNOWN &&
                     pspec->service_type_state == AXIAM_MGMT_FIELD_UNSTATED)
                member = "service_type";
            if (member) {
                char msg[256];
                snprintf(msg, sizeof msg,
                         "network profile for \"%s\": the server holds a %s whose value is unknown to "
                         "this SDK, and the manifest does not state it; stating it is the only "
                         "way to update the profile", pspec->segment, member);
                rc = refuse(err, msg);
                goto done;
            }
        }
    }

done:
    free(ordered);
    axiam_mgmt_network_segment_response_page_free(segs);
    axiam_mgmt_network_reply_profile_page_free(profs);
    return rc;
}

/* ---------------------------------------------------------------- */
/* Apply                                                            */
/* ---------------------------------------------------------------- */

/*
 * Perform one entity change. Writes the entity's id back into `ch->id` on a
 * successful CREATE (it arrives with none) so a binding -- or a CHILD resource's
 * parent_id -- planned/applied against a subject/resource created in THIS SAME apply
 * can resolve it.
 *
 * `plan` is what a resource's `depends_on` (its manifest-local PARENT key -- the same
 * field §27.6 rule 5 already orders a parent before its child with) resolves through,
 * via resolved_id_for_key(): order_entities() guarantees the parent's entry in
 * `plan->changes[]` -- and so its `.id` -- is already populated (existing, or just
 * created) by the time a child resource's perform() runs (§13 row 17 defect #1).
 *
 * `out_secret` is non-NULL only when the caller is prepared to receive a
 * service-account Create's one-time client_secret (CONTRACT.md §27.5 rule 5); every
 * other path leaves `*out_secret` untouched (NULL, from the caller's own init).
 */
static axiam_error_kind_t perform(axiam_client_t *c, const axiam_mgmt_plan_t *plan,
                                  axiam_mgmt_planned_change_t *ch,
                                  axiam_sensitive_t **out_secret, axiam_error_t *err) {
    const axiam_mgmt_manifest_entity_t *e = ch->entity;
    int create = ch->action == AXIAM_MGMT_CHANGE_CREATE;

    if (e->kind == AXIAM_MGMT_MANIFEST_RESOURCE) {
        if (create) {
            axiam_mgmt_create_resource_request_t body;
            memset(&body, 0, sizeof body);
            body.name = (char *) e->name;
            /* §13 row 17 defect #2: resource_type is REQUIRED on the wire and
             * axiam_mgmt_manifest_validate() now refuses a manifest that omits it
             * before any request -- there is no fallback here to silently invent. */
            body.resource_type = (char *) e->resource_type;
            body.metadata = (char *) e->metadata_json;
            /* §13 row 17 defect #1: a nested resource's parent, resolved to the
             * PARENT's server id -- NULL (omitted) for a root resource, whose
             * `depends_on` is NULL. */
            body.parent_id = (char *) resolved_id_for_key(plan, e->kind, e->depends_on);
            axiam_mgmt_resource_t *out = NULL;
            axiam_error_kind_t rc = axiam_resources_create(c, &body, &out, err);
            if (rc == AXIAM_OK && out) ch->id = axiam_strdup0(out->id);
            axiam_mgmt_resource_free(out);
            return rc;
        }
        axiam_mgmt_update_resource_request_t body;
        memset(&body, 0, sizeof body);
        body.name = (char *) e->name;
        body.metadata = (char *) e->metadata_json;
        axiam_mgmt_resource_t *out = NULL;
        axiam_error_kind_t rc = axiam_resources_update(c, ch->id, &body, &out, err);
        axiam_mgmt_resource_free(out);
        return rc;
    }

    if (e->kind == AXIAM_MGMT_MANIFEST_PERMISSION) {
        if (create) {
            axiam_mgmt_create_permission_request_t body;
            memset(&body, 0, sizeof body);
            body.action = (char *) e->action;
            body.description = (char *) (e->description ? e->description : "");
            axiam_mgmt_permission_t *out = NULL;
            axiam_error_kind_t rc = axiam_permissions_create(c, &body, &out, err);
            if (rc == AXIAM_OK && out) ch->id = axiam_strdup0(out->id);
            axiam_mgmt_permission_free(out);
            return rc;
        }
        axiam_mgmt_update_permission_request_t body;
        memset(&body, 0, sizeof body);
        body.description = (char *) e->description;
        axiam_mgmt_permission_t *out = NULL;
        axiam_error_kind_t rc = axiam_permissions_update(c, ch->id, &body, &out, err);
        axiam_mgmt_permission_free(out);
        return rc;
    }

    if (e->kind == AXIAM_MGMT_MANIFEST_ROLE) {
        if (create) {
            axiam_mgmt_create_role_request_t body;
            memset(&body, 0, sizeof body);
            body.name = (char *) e->name;
            body.description = (char *) (e->description ? e->description : "");
            body.is_global = e->is_global;
            axiam_mgmt_role_t *out = NULL;
            axiam_error_kind_t rc = axiam_roles_create(c, &body, &out, err);
            if (rc == AXIAM_OK && out) ch->id = axiam_strdup0(out->id);
            axiam_mgmt_role_free(out);
            return rc;
        }
        axiam_mgmt_update_role_t body;
        memset(&body, 0, sizeof body);
        body.description = (char *) e->description;
        axiam_mgmt_role_t *out = NULL;
        axiam_error_kind_t rc = axiam_roles_update(c, ch->id, &body, &out, err);
        axiam_mgmt_role_free(out);
        return rc;
    }

    if (e->kind == AXIAM_MGMT_MANIFEST_GROUP) {
        if (create) {
            axiam_mgmt_create_group_request_t body;
            memset(&body, 0, sizeof body);
            body.name = (char *) e->name;
            body.description = (char *) (e->description ? e->description : "");
            axiam_mgmt_group_t *out = NULL;
            axiam_error_kind_t rc = axiam_groups_create(c, &body, &out, err);
            if (rc == AXIAM_OK && out) ch->id = axiam_strdup0(out->id);
            axiam_mgmt_group_free(out);
            return rc;
        }
        axiam_mgmt_update_group_t body;
        memset(&body, 0, sizeof body);
        body.description = (char *) e->description;
        axiam_mgmt_group_t *out = NULL;
        axiam_error_kind_t rc = axiam_groups_update(c, ch->id, &body, &out, err);
        axiam_mgmt_group_free(out);
        return rc;
    }

    /* AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT (contract 1.51, §27.6.1 item 3). `status` is
     * not a manifest field in 1.51; `description` is the only field UPDATE reconciles. */
    if (create) {
        axiam_mgmt_create_service_account_request_t body;
        memset(&body, 0, sizeof body);
        body.name = (char *) e->name;
        body.description = (char *) (e->description ? e->description : "");
        axiam_mgmt_service_account_created_response_t *out = NULL;
        axiam_error_kind_t rc = axiam_service_accounts_create(c, &body, &out, err);
        if (rc == AXIAM_OK && out) {
            ch->id = axiam_strdup0(out->id);
            /* §27.5 rule 5: the outcome carries the one-time secret, Sensitive<T>,
             * exactly as the imperative `create` returns it. Handed to the caller
             * (never rotated to reconcile, never dropped) -- ownership transfers: the
             * response struct's OWN copy is freed below without touching this one. */
            if (out_secret && out->client_secret) {
                *out_secret = axiam_sensitive_new(axiam_sensitive_reveal(out->client_secret));
            }
        }
        axiam_mgmt_service_account_created_response_free(out);
        return rc;
    }
    axiam_mgmt_update_service_account_t body;
    memset(&body, 0, sizeof body);
    body.description = (char *) e->description;
    axiam_mgmt_service_account_response_t *out = NULL;
    axiam_error_kind_t rc = axiam_service_accounts_update(c, ch->id, &body, &out, err);
    axiam_mgmt_service_account_response_free(out);
    return rc;
}

/*
 * Perform one role-binding change. Resolves subject/role/resource ids from the plan's
 * OWN entity changes (post their own perform(), so a subject/role/resource created
 * earlier in this same apply has an id by now).
 *
 * A CREATE assigns, a REMOVE unassigns naming its resource (none for a tenant-wide one);
 * plan order puts the CREATEs of a role before its REMOVEs, and a failure stops the apply,
 * so nothing is ever unassigned to make room.
 *
 * An UPDATE (inherit alone; one scope holds one assignment) unassigns, then assigns,
 * carrying `tenant_scope` across. If the ASSIGN half fails, attempt to reassign the
 * PREVIOUS binding, if this run removed it, and record whether that restore itself succeeded
 * (`restore_attempted`/`restore_succeeded` on the report, and the restore's own
 * `restore_error` when it did not).
 */
/* Put `note` in front of the error's message, keeping its kind and cause. */
static void prefix_message(axiam_error_t *err, const char *note) {
    if (!err) return;
    char msg[sizeof err->message];
    snprintf(msg, sizeof msg, "%.150s: %.100s", note, err->message);
    memcpy(err->message, msg, strlen(msg) + 1);
}

/*
 * Unassign for the apply. AXIAM's own 404 (a JSON object whose `error` is "not_found")
 * says the subject no longer holds what the plan wanted gone (contract 1.75, S2-R6), so
 * it counts as done; `*removed` says whether THIS call removed it. An unknown role or
 * subject is not told apart from an assignment already removed; either way there is
 * nothing left to remove. A 404 of anything else (a proxy's page, an empty body, a
 * session refresh's) and every other error are returned as they are.
 */
static axiam_error_kind_t unassign_binding(axiam_client_t *c, int is_group,
                                           const char *role_id, const char *subject_id,
                                           const char *resource_id, int *removed,
                                           axiam_error_t *err) {
    axiam_error_t local;
    axiam_error_reset(&local);
    axiam_mgmt_not_found_reset();
    axiam_error_kind_t rc = is_group
            ? axiam_roles_unassign_from_group(c, role_id, subject_id, resource_id, &local)
            : axiam_roles_unassign_from_service_account(c, role_id, subject_id, resource_id,
                                                        &local);
    if (removed) *removed = rc == AXIAM_OK;
    if (rc == AXIAM_ERR_AUTHZ && axiam_mgmt_error_class(&local) == AXIAM_MGMT_ERR_NOT_FOUND &&
        axiam_mgmt_not_found_was_axiam()) {
        if (err) axiam_error_reset(err);
        return AXIAM_OK;
    }
    if (err) *err = local;
    return rc;
}

static axiam_error_kind_t perform_binding(axiam_client_t *c, const axiam_mgmt_plan_t *plan,
                                          axiam_mgmt_planned_binding_t *pb,
                                          axiam_mgmt_apply_report_t *report,
                                          axiam_error_t *err) {
    const axiam_mgmt_manifest_entity_t *subj = pb->subject;
    const axiam_mgmt_role_binding_t *rb = pb->binding;
    int is_group = subj->kind == AXIAM_MGMT_MANIFEST_GROUP;

    const char *subject_id = resolved_id_for_key(plan, subj->kind, subj->key);
    const char *role_id = resolved_id_for_key(plan, AXIAM_MGMT_MANIFEST_ROLE, rb->role_key);
    const char *resource_id = rb->resource_key ? resolved_id_for_key(plan, AXIAM_MGMT_MANIFEST_RESOURCE, rb->resource_key) : NULL;
    if (pb->action == AXIAM_MGMT_BINDING_REMOVE) resource_id = pb->old_resource_id;
    if (!subject_id || !role_id || (rb->resource_key && !resource_id)) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                        "manifest: could not resolve a role binding's subject, role or "
                        "resource id (an earlier action must have failed)");
        return AXIAM_ERR_NETWORK;
    }

    if (pb->action == AXIAM_MGMT_BINDING_REMOVE) {
        axiam_error_kind_t rrc =
                unassign_binding(c, is_group, role_id, subject_id, resource_id, NULL, err);
        if (rrc != AXIAM_OK) {
            char note[160];
            snprintf(note, sizeof note, "the assignment of role \"%s\" %s%s remains",
                     rb->role_key, resource_id ? "on resource " : "tenant-wide",
                     resource_id ? resource_id : "");
            prefix_message(err, note);
        }
        return rrc;
    }

    int removed = 0;
    if (pb->action == AXIAM_MGMT_BINDING_UPDATE) {
        axiam_error_kind_t urc = unassign_binding(c, is_group, role_id, subject_id,
                                                  pb->old_resource_id, &removed, err);
        if (urc != AXIAM_OK) return urc; /* the OLD binding is still intact; nothing to restore */
    }

    axiam_error_kind_t rc;
    if (is_group) {
        axiam_mgmt_assign_role_to_group_request_t body;
        memset(&body, 0, sizeof body);
        body.group_id = (char *) subject_id;
        body.resource_id = (char *) resource_id;
        if (rb->inherit_false) { body.inherit = 0; body.has_inherit = 1; }
        body.tenant_scope = pb->old_tenant_scope; /* NULL/0: absent, never [] */
        body.tenant_scope_count = pb->old_tenant_scope_count;
        rc = axiam_roles_assign_to_group(c, role_id, &body, err);
    } else {
        axiam_mgmt_assign_role_to_service_account_request_t body;
        memset(&body, 0, sizeof body);
        body.service_account_id = (char *) subject_id;
        body.resource_id = (char *) resource_id;
        if (rb->inherit_false) { body.inherit = 0; body.has_inherit = 1; }
        body.tenant_scope = pb->old_tenant_scope;
        body.tenant_scope_count = pb->old_tenant_scope_count;
        rc = axiam_roles_assign_to_service_account(c, role_id, &body, err);
    }

    if (rc != AXIAM_OK && pb->action == AXIAM_MGMT_BINDING_CREATE && err &&
        err->transport_cause == 409)
        prefix_message(err, "several scopes for one role need AXIAM 1.8.0 or later");

    if (rc != AXIAM_OK && pb->action == AXIAM_MGMT_BINDING_UPDATE && !removed)
        prefix_message(err, "the previous assignment was already gone; "
                            "the subject holds no such binding");

    /* A run that removed nothing has nothing to restore. */
    if (rc != AXIAM_OK && removed) {
        if (report) report->restore_attempted = 1;
        axiam_error_t restore_err;
        axiam_error_reset(&restore_err);
        axiam_error_kind_t rrc;
        if (is_group) {
            axiam_mgmt_assign_role_to_group_request_t restore;
            memset(&restore, 0, sizeof restore);
            restore.group_id = (char *) subject_id;
            restore.resource_id = pb->old_resource_id;
            if (!pb->old_inherit) { restore.inherit = 0; restore.has_inherit = 1; }
            restore.tenant_scope = pb->old_tenant_scope;
            restore.tenant_scope_count = pb->old_tenant_scope_count;
            rrc = axiam_roles_assign_to_group(c, role_id, &restore, &restore_err);
        } else {
            axiam_mgmt_assign_role_to_service_account_request_t restore;
            memset(&restore, 0, sizeof restore);
            restore.service_account_id = (char *) subject_id;
            restore.resource_id = pb->old_resource_id;
            if (!pb->old_inherit) { restore.inherit = 0; restore.has_inherit = 1; }
            restore.tenant_scope = pb->old_tenant_scope;
            restore.tenant_scope_count = pb->old_tenant_scope_count;
            rrc = axiam_roles_assign_to_service_account(c, role_id, &restore, &restore_err);
        }
        if (report) {
            report->restore_succeeded = (rrc == AXIAM_OK) ? 1 : 0;
            if (rrc != AXIAM_OK) report->restore_error = restore_err;
        }
    }
    return rc;
}

static void report_entity_failure(axiam_mgmt_apply_report_t *report,
                                  const axiam_mgmt_plan_t *plan,
                                  size_t done, size_t failed_index) {
    if (!report) return;
    report->applied = done;
    report->failed = (long) failed_index;
    size_t left = 0;
    for (size_t j = failed_index + 1; j < plan->count; j++)
        if (plan->changes[j].action != AXIAM_MGMT_CHANGE_UNCHANGED) left++;
    report->remaining = left;
}

static void report_binding_failure(axiam_mgmt_apply_report_t *report,
                                   const axiam_mgmt_plan_t *plan,
                                   size_t done, size_t failed_index) {
    if (!report) return;
    report->bindings_applied = done;
    report->failed_binding = (long) failed_index;
    size_t left = 0;
    for (size_t j = failed_index + 1; j < plan->binding_count; j++)
        if (plan->bindings[j].action != AXIAM_MGMT_BINDING_NOCHANGE) left++;
    report->bindings_remaining = left;
}

/* Takes ownership of `secret` on success; returns 0 (leaving it to the caller to free)
 * only on allocation failure. */
static int record_created_secret(axiam_mgmt_apply_report_t *report, const char *key,
                                 axiam_sensitive_t *secret) {
    if (!report) return 0;
    axiam_mgmt_created_secret_t *grown = (axiam_mgmt_created_secret_t *) realloc(
            report->created_secrets, (report->created_secrets_count + 1) * sizeof(*grown));
    if (!grown) return 0;
    report->created_secrets = grown;
    report->created_secrets[report->created_secrets_count].key = axiam_strdup0(key);
    report->created_secrets[report->created_secrets_count].client_secret = secret;
    report->created_secrets_count++;
    return 1;
}

/* ---------------------------------------------------------------- */
/* The `network` namespace -- apply (CONTRACT.md §27.6.2 items 4-5)  */
/* ---------------------------------------------------------------- */

/* The SEGMENT item a PROFILE item follows (the same spec). */
static const axiam_mgmt_planned_network_t *segment_item_of(const axiam_mgmt_plan_t *plan,
                                                           const axiam_mgmt_planned_network_t *profile) {
    for (size_t i = 0; i < plan->network_count; i++)
        if (plan->network[i].item == AXIAM_MGMT_NETWORK_SEGMENT &&
            plan->network[i].segment_spec == profile->segment_spec)
            return &plan->network[i];
    return NULL;
}

/* Fill a NetworkReplyProfileInput: every stated member, and -- when `read` is given, which is
 * the body of an Update -- every UNSTATED one CARRIED from the read (silence is not an
 * assertion, and a replacement would otherwise clear it). A member stated as NULL is
 * "none": the key is left out, and `null` is never sent. A value the read decoded as
 * unknown is never re-sent (§36.2); an Update cannot reach that branch, because `plan`
 * refuses it unless the manifest states the member (§27.6.2 item 4), so it is only a
 * guard. */
static void fill_profile_input(axiam_mgmt_network_reply_profile_input_t *in,
                               const axiam_mgmt_network_profile_spec_t *spec,
                               const axiam_mgmt_network_reply_profile_t *read) {
    memset(in, 0, sizeof *in);
    in->session_timeout_secs = spec->session_timeout_secs;
    if (read) in->dictionary = read->dictionary;

    axiam_mgmt_radius_termination_action_t ta;
    if (spec->termination_action && known_termination_action(spec->termination_action, &ta)) {
        in->termination_action = ta;
        in->has_termination_action = 1;
    } else if (read && read->termination_action != AXIAM_MGMT_RADIUS_TERMINATION_ACTION_UNKNOWN) {
        in->termination_action = read->termination_action;
        in->has_termination_action = 1;
    }

    if (spec->idle_timeout_state == AXIAM_MGMT_FIELD_SET) {
        in->idle_timeout_secs = spec->idle_timeout_secs;
        in->has_idle_timeout_secs = 1;
    } else if (spec->idle_timeout_state == AXIAM_MGMT_FIELD_UNSTATED && read && read->has_idle_timeout_secs) {
        in->idle_timeout_secs = read->idle_timeout_secs;
        in->has_idle_timeout_secs = 1;
    }

    if (spec->filter_id_state == AXIAM_MGMT_FIELD_SET) in->filter_id = (char *) spec->filter_id;
    else if (spec->filter_id_state == AXIAM_MGMT_FIELD_UNSTATED && read) in->filter_id = read->filter_id;

    axiam_mgmt_radius_service_type_t st;
    if (spec->service_type_state == AXIAM_MGMT_FIELD_SET &&
        known_service_type(spec->service_type, &st)) {
        in->service_type = st;
        in->has_service_type = 1;
    } else if (spec->service_type_state == AXIAM_MGMT_FIELD_UNSTATED && read && read->has_service_type &&
               read->service_type != AXIAM_MGMT_RADIUS_SERVICE_TYPE_UNKNOWN) {
        in->service_type = read->service_type;
        in->has_service_type = 1;
    }
}

static axiam_error_kind_t perform_network(axiam_client_t *c, const axiam_mgmt_plan_t *plan,
                                          axiam_mgmt_planned_network_t *n, axiam_error_t *err) {
    int create = n->action == AXIAM_MGMT_CHANGE_CREATE;

    if (n->item == AXIAM_MGMT_NETWORK_POLICY) {
        /* The cap: the version the plan read (0 for a tenant that has never written one). */
        axiam_mgmt_replace_network_policy_request_t body;
        memset(&body, 0, sizeof body);
        body.session_timeout_max_secs = n->policy_spec->session_timeout_max_secs;
        body.version = n->read_policy->version;
        axiam_mgmt_network_policy_response_t *out = NULL;
        axiam_error_kind_t rc = axiam_network_replace_policy(c, &body, &out, err);
        axiam_mgmt_network_policy_response_free(out);
        return rc;
    }

    if (n->item == AXIAM_MGMT_NETWORK_SEGMENT) {
        const axiam_mgmt_network_segment_spec_t *spec = n->segment_spec;
        axiam_mgmt_network_segment_response_t *out = NULL;
        axiam_error_kind_t rc;
        if (create) {
            axiam_mgmt_create_network_segment_request_t body;
            memset(&body, 0, sizeof body);
            axiam_mgmt_network_segment_kind_from_wire(spec->kind, &body.kind);
            body.site_key = (char *) spec->site;
            body.name = (char *) spec->name;
            body.vlan_id = spec->vlan_id;
            if (spec->rank_state == AXIAM_MGMT_FIELD_SET) { body.rank = spec->rank; body.has_rank = 1; }
            /* In the order the manifest states it (item 3). */
            if (spec->filter_ids) {
                body.filter_ids = (char **) spec->filter_ids;
                body.filter_ids_count = spec->filter_ids_count;
            }
            if (spec->enabled_state == AXIAM_MGMT_FIELD_SET) { body.enabled = spec->enabled != 0; body.has_enabled = 1; }
            rc = axiam_network_create_segment(c, &body, &out, err);
        } else {
            /* A full replacement, built from the read. `kind`, `site_key` and `name` are
             * not in it (§36.2). */
            const axiam_mgmt_network_segment_response_t *read = n->read_segment;
            char *no_filter_ids[1] = { NULL };
            axiam_mgmt_replace_network_segment_request_t body;
            memset(&body, 0, sizeof body);
            body.version = read->version;
            body.vlan_id = spec->vlan_id;
            if (spec->rank_state == AXIAM_MGMT_FIELD_SET) { body.rank = spec->rank; body.has_rank = 1; }
            else if (spec->rank_state == AXIAM_MGMT_FIELD_UNSTATED && read->has_rank) {
                body.rank = read->rank;
                body.has_rank = 1;
            } /* NULL: "none" -- the key stays out */
            if (spec->filter_ids) {
                body.filter_ids = (char **) spec->filter_ids;
                body.filter_ids_count = spec->filter_ids_count;
            } else if (read->filter_ids) {
                body.filter_ids = read->filter_ids;
                body.filter_ids_count = read->filter_ids_count;
            } else {
                body.filter_ids = no_filter_ids; /* required: an empty envelope, sent as [] */
            }
            body.enabled = spec->enabled_state == AXIAM_MGMT_FIELD_SET ? (spec->enabled != 0)
                                                                        : (read->enabled != 0);
            rc = axiam_network_replace_segment(c, read->id, &body, &out, err);
        }
        if (rc == AXIAM_OK && out) {
            /* What a profile that follows sends as `segment_version`: the WRITE's response. */
            n->applied_segment_id = axiam_strdup0(out->id);
            n->applied_segment_version = out->version;
        }
        axiam_mgmt_network_segment_response_free(out);
        return rc;
    }

    /* AXIAM_MGMT_NETWORK_PROFILE */
    const axiam_mgmt_planned_network_t *owner = segment_item_of(plan, n);
    const char *seg_id = NULL;
    long seg_version = 0;
    if (owner && owner->applied_segment_id) {
        seg_id = owner->applied_segment_id;
        seg_version = owner->applied_segment_version;
    } else if (owner && owner->read_segment) {
        seg_id = owner->read_segment->id;
        seg_version = owner->read_segment->version;
    }
    if (!seg_id) {
        axiam_error_set(err, AXIAM_ERR_NETWORK, 0,
                        "manifest: could not resolve a network profile's segment (an earlier "
                        "action must have failed)");
        return AXIAM_ERR_NETWORK;
    }

    axiam_mgmt_network_reply_profile_input_t input;
    axiam_mgmt_network_reply_profile_t *out = NULL;
    axiam_error_kind_t rc;
    if (create) {
        fill_profile_input(&input, n->profile_spec, NULL);
        axiam_mgmt_create_network_reply_profile_request_t body;
        memset(&body, 0, sizeof body);
        body.segment_id = (char *) seg_id;
        body.segment_version = seg_version;
        body.profile = &input;
        rc = axiam_network_create_profile(c, &body, &out, err);
    } else {
        fill_profile_input(&input, n->profile_spec, n->read_profile);
        axiam_mgmt_replace_network_reply_profile_request_t body;
        memset(&body, 0, sizeof body);
        body.version = n->read_profile->version;
        body.segment_version = seg_version;
        body.profile = &input;
        rc = axiam_network_replace_profile(c, seg_id, &body, &out, err);
    }
    axiam_mgmt_network_reply_profile_free(out);
    return rc;
}

static void report_network_failure(axiam_mgmt_apply_report_t *report, const axiam_mgmt_plan_t *plan,
                                   size_t done, size_t failed_index, const axiam_error_t *err) {
    if (!report) return;
    report->network_applied = done;
    report->failed_network = (long) failed_index;
    size_t left = 0;
    for (size_t j = failed_index + 1; j < plan->network_count; j++)
        if (plan->network[j].action != AXIAM_MGMT_CHANGE_UNCHANGED) left++;
    report->network_remaining = left;
    /* §27.6.2 item 5: the 409's sub-code is part of the outcome. */
    if (err) snprintf(report->network_reason_code, sizeof report->network_reason_code, "%s", err->reason_code);
}

/*
 * §27.6 rule 5's order, restricted to what this port's manifest covers: resources,
 * permissions, roles, groups, GROUP BINDINGS, service accounts, SERVICE-ACCOUNT
 * BINDINGS. plan->changes[] is already sorted by kind (order_entities()), and
 * plan->bindings[] is already grouped group-then-service-account (axiam_mgmt_plan()'s
 * two-pass binding loop) -- so each phase boundary is one linear scan for the first
 * index of the next kind, and this function just walks the four phases in order,
 * stopping at the first failure exactly as §27.7 requires.
 */
static axiam_error_kind_t apply_pinned(axiam_client_t *c, const axiam_mgmt_manifest_t *manifest,
                                    axiam_mgmt_apply_report_t *report, axiam_error_t *err) {
    if (report) {
        memset(report, 0, sizeof(*report));
        report->failed = -1;
        report->failed_binding = -1;
        report->failed_network = -1;
    }

    axiam_mgmt_plan_t *plan = NULL;
    axiam_error_kind_t rc = axiam_mgmt_plan(c, manifest, &plan, err);
    if (rc != AXIAM_OK) return rc;

    size_t sa_entity_start = plan->count;
    for (size_t i = 0; i < plan->count; i++) {
        if (plan->changes[i].entity->kind == AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT) {
            sa_entity_start = i;
            break;
        }
    }
    size_t sa_binding_start = plan->binding_count;
    for (size_t i = 0; i < plan->binding_count; i++) {
        if (plan->bindings[i].subject->kind == AXIAM_MGMT_MANIFEST_SERVICE_ACCOUNT) {
            sa_binding_start = i;
            break;
        }
    }

    size_t done_entities = 0;
    size_t done_bindings = 0;

    /* Phase 1: resources, permissions, roles, groups. */
    for (size_t i = 0; i < sa_entity_start; i++) {
        if (plan->changes[i].action == AXIAM_MGMT_CHANGE_UNCHANGED) continue;
        rc = perform(c, plan, &plan->changes[i], NULL, err);
        if (rc != AXIAM_OK) {
            /* §27.7: stop here, do not undo what landed. A partial apply against a live
             * IAM tenant is a state an operator inspects and resumes from; an automatic
             * rollback would issue a second wave of writes at exactly the moment the
             * server is already saying something is wrong. */
            report_entity_failure(report, plan, done_entities, i);
            axiam_mgmt_plan_free(plan);
            return rc;
        }
        done_entities++;
    }

    /* Phase 2: group role bindings -- every declared group now exists. */
    for (size_t i = 0; i < sa_binding_start; i++) {
        if (plan->bindings[i].action == AXIAM_MGMT_BINDING_NOCHANGE) continue;
        rc = perform_binding(c, plan, &plan->bindings[i], report, err);
        if (rc != AXIAM_OK) {
            report_binding_failure(report, plan, done_bindings, i);
            if (report) report->applied = done_entities;
            axiam_mgmt_plan_free(plan);
            return rc;
        }
        done_bindings++;
    }

    /* Phase 3: service accounts. */
    for (size_t i = sa_entity_start; i < plan->count; i++) {
        if (plan->changes[i].action == AXIAM_MGMT_CHANGE_UNCHANGED) continue;
        axiam_sensitive_t *secret = NULL;
        rc = perform(c, plan, &plan->changes[i], &secret, err);
        if (secret) {
            /* §27.5 rule 5: recorded even when a LATER action of this same apply
             * fails -- this happens BEFORE the failure check below, not after. */
            if (!record_created_secret(report, plan->changes[i].entity->key, secret))
                axiam_sensitive_free(secret); /* OOM recording it; the secret itself is lost */
        }
        if (rc != AXIAM_OK) {
            report_entity_failure(report, plan, done_entities, i);
            if (report) report->bindings_applied = done_bindings;
            axiam_mgmt_plan_free(plan);
            return rc;
        }
        done_entities++;
    }

    /* Phase 4: service-account role bindings. */
    for (size_t i = sa_binding_start; i < plan->binding_count; i++) {
        if (plan->bindings[i].action == AXIAM_MGMT_BINDING_NOCHANGE) continue;
        rc = perform_binding(c, plan, &plan->bindings[i], report, err);
        if (rc != AXIAM_OK) {
            report_binding_failure(report, plan, done_bindings, i);
            if (report) report->applied = done_entities;
            axiam_mgmt_plan_free(plan);
            return rc;
        }
        done_bindings++;
    }

    /* Phase 5 (contract 1.62, §27.6.2): the `network` namespace, last -- the policy, then
     * the segments, then the profiles. A failure, a `409` included, is that action's: the
     * apply stops here, nothing is retried, and the report names the action and the
     * `reason_code`. Re-running after fixing the cause is the recovery (§27.6 rule 7). */
    size_t done_network = 0;
    for (size_t i = 0; i < plan->network_count; i++) {
        if (plan->network[i].action == AXIAM_MGMT_CHANGE_UNCHANGED) continue;
        rc = perform_network(c, plan, &plan->network[i], err);
        if (rc != AXIAM_OK) {
            report_network_failure(report, plan, done_network, i, err);
            if (report) {
                report->applied = done_entities;
                report->bindings_applied = done_bindings;
            }
            axiam_mgmt_plan_free(plan);
            return rc;
        }
        done_network++;
    }

    if (report) {
        report->applied = done_entities;
        report->bindings_applied = done_bindings;
        report->network_applied = done_network;
    }
    axiam_mgmt_plan_free(plan);
    axiam_error_reset(err);
    return AXIAM_OK;
}

axiam_error_kind_t axiam_mgmt_apply(axiam_client_t *c, const axiam_mgmt_manifest_t *manifest,
                                    axiam_mgmt_apply_report_t *report, axiam_error_t *err) {
    /* §9 rule 10: one operation of many requests, all under one session. */
    axiam_mgmt_pin_t previous = axiam_mgmt_pin_begin(c);
    axiam_error_kind_t rc = apply_pinned(c, manifest, report, err);
    axiam_mgmt_pin_end(previous);
    return rc;
}
