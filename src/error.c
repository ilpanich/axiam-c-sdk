#include <stdio.h>
#include <string.h>

#include "axiam/error.h"
#include "cJSON.h"
#include "internal.h"

axiam_error_kind_t axiam_error_kind_from_http_status(long status) {
    if (status >= 200 && status < 300) return AXIAM_OK;
    switch (status) {
        case 401: return AXIAM_ERR_AUTH;
        case 403:
        case 409: return AXIAM_ERR_AUTHZ;
        /* Everything else -- 400 (malformed request), 408 (timeout), 429 (rate limited),
         * 5xx and any other unexpected status -- is a transport-level anomaly. */
        default: return AXIAM_ERR_NETWORK;
    }
}

int axiam_second_factor_required(long status, const char *body, axiam_error_t *err) {
    if (status != 403 || !body) return 0;
    cJSON *root = cJSON_Parse(body);
    const cJSON *error = cJSON_GetObjectItemCaseSensitive(root, "error");
    const cJSON *reason = cJSON_GetObjectItemCaseSensitive(root, "reason_code");
    int yes = cJSON_IsString(error) && strcmp(error->valuestring, "step_up_required") == 0 &&
              cJSON_IsString(reason) && strcmp(reason->valuestring, "second_factor") == 0;
    cJSON_Delete(root);
    if (yes && err) {
        axiam_error_set(err, AXIAM_ERR_SECOND_FACTOR_REQUIRED, status,
                        "a proof of a second factor is required (factor_proof)");
        snprintf(err->reason_code, sizeof err->reason_code, "%s", "second_factor");
    }
    return yes;
}

void axiam_error_reset(axiam_error_t *err) {
    if (!err) return;
    err->kind = AXIAM_OK;
    err->message[0] = '\0';
    err->transport_cause = 0;
    err->oauth_error[0] = '\0';
    err->id_token_reason[0] = '\0';
    err->reason_code[0] = '\0';
    err->action[0] = '\0';
    err->resource_id[0] = '\0';
    err->oauth_error_description[0] = '\0';
    err->oauth_retry_after_ms = 0;
}

void axiam_error_set(axiam_error_t *err, axiam_error_kind_t kind, long cause,
                     const char *msg) {
    if (!err) return;
    err->kind = kind;
    err->transport_cause = cause;
    /* Cleared on every set: an `oauth_error` left over from an earlier failure
     * on the same struct would read as a code the current one never carried.
     * The §20 grant fills it back in after calling this, as §12.4 does for
     * `id_token_reason`. */
    err->oauth_error[0] = '\0';
    err->id_token_reason[0] = '\0';
    /* Same reason, for the §36.4 / SDK-Q02 members: a `reason_code` left over from an
     * earlier `409` must not read as the code of this failure. */
    err->reason_code[0] = '\0';
    err->action[0] = '\0';
    err->resource_id[0] = '\0';
    err->oauth_error_description[0] = '\0';
    err->oauth_retry_after_ms = 0;
    if (msg) {
        /* Copy + guarantee NUL-termination; message must never carry a token. */
        strncpy(err->message, msg, sizeof(err->message) - 1);
        err->message[sizeof(err->message) - 1] = '\0';
    } else {
        err->message[0] = '\0';
    }
}

const char *axiam_error_kind_str(axiam_error_kind_t kind) {
    switch (kind) {
        case AXIAM_OK: return "ok";
        case AXIAM_ERR_AUTH: return "auth";
        case AXIAM_ERR_AUTHZ: return "authz";
        case AXIAM_ERR_NETWORK: return "network";
        case AXIAM_ERR_SECOND_FACTOR_REQUIRED: return "second_factor_required";
        default: return "unknown";
    }
}
