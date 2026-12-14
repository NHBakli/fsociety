#ifndef FIVENINE_LOGIC_H
#define FIVENINE_LOGIC_H

#include <stdbool.h>

/**
 * @brief Compare two strings ignoring ASCII case.
 *
 * @param[in] a First string (may be NULL).
 * @param[in] b Second string (may be NULL).
 * @return true when both strings are non-NULL and equal ignoring case.
 */
bool fivenine_ci_equals(const char *a, const char *b);

/**
 * @brief Search a substring ignoring ASCII case.
 *
 * @param[in] haystack String to search in (may be NULL).
 * @param[in] needle   Substring to look for (non-NULL, non-empty).
 * @return true when needle is found in haystack ignoring case.
 */
bool fivenine_ci_contains(const char *haystack, const char *needle);

/**
 * @brief Tell whether a service name is on the persistence blocklist.
 *
 * @param[in] name Service name (may be NULL).
 * @return true when the name is NULL or matches a blocklisted service.
 */
bool fivenine_is_blocked(const char *name);

/**
 * @brief Tell whether a ServiceDll value points to the implant.
 *
 * @param[in] dll         ServiceDll value (may be NULL).
 * @param[in] implant_dll Expected implant DLL path (may be NULL).
 * @return true when dll matches the implant path or the WebCache copy.
 */
bool fivenine_dll_is_implant(const char *dll, const char *implant_dll);

/** Inputs describing one service candidate for the hijack. */
typedef struct fivenine_candidate_info_s {
    const char *binary_path; /* NULL when unknown. */
    const char *dll;         /* ServiceDll value (NULL when has_dll is false). */
    bool has_dll;            /* Whether a ServiceDll value was read. */
    bool is_disabled;        /* SERVICE_DISABLED. */
    bool is_auto_start;      /* SERVICE_AUTO_START. */
} fivenine_candidate_info_s;

/**
 * @brief Decide whether a service candidate can be hijacked.
 *
 * The service must not be disabled, must run inside svchost.exe, must already
 * have a ServiceDll value that is not the implant, and must be auto-start when
 * require_auto is set.
 *
 * @param[in] info        Candidate description (non-NULL).
 * @param[in] require_auto Require SERVICE_AUTO_START.
 * @param[in] implant_dll Implant DLL path used to skip already-hijacked services.
 * @return true when the candidate is eligible.
 */
bool fivenine_candidate_eligible(const fivenine_candidate_info_s *info, bool require_auto,
                                 const char *implant_dll);

#endif /* FIVENINE_LOGIC_H */
