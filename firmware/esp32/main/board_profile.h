#ifndef FACEACCESS_BOARD_PROFILE_H
#define FACEACCESS_BOARD_PROFILE_H

/* Pin reservations for review. The software build does not configure GPIO. */
#if defined(CONFIG_IDF_TARGET_ESP32) && !defined(CONFIG_IDF_TARGET_ESP32C3)
#define BOARD_PIN_ALLOWED(pin) ((pin) == 25 || (pin) == 26 || (pin) == 27 || (pin) == 32 || (pin) == 33)
enum { BOARD_OPEN = 32, BOARD_CLOSED = 33, BOARD_OBSTACLE = 25, BOARD_CUTOFF = 26, BOARD_PROOF = 27 };
#elif defined(CONFIG_IDF_TARGET_ESP32C3) && !defined(CONFIG_IDF_TARGET_ESP32)
#define BOARD_PIN_ALLOWED(pin) ((pin) == 0 || (pin) == 1 || (pin) == 3 || (pin) == 4 || (pin) == 10)
enum { BOARD_OPEN = 0, BOARD_CLOSED = 1, BOARD_OBSTACLE = 3, BOARD_CUTOFF = 10, BOARD_PROOF = 4 };
#else
#error "Unsupported FaceAccess board profile"
#endif

#define BOARD_MASK(pin) (1ULL << (pin))
_Static_assert(BOARD_PIN_ALLOWED(BOARD_OPEN) && BOARD_PIN_ALLOWED(BOARD_CLOSED) &&
               BOARD_PIN_ALLOWED(BOARD_OBSTACLE) && BOARD_PIN_ALLOWED(BOARD_CUTOFF) &&
               BOARD_PIN_ALLOWED(BOARD_PROOF), "Pin outside the reviewed profile");
_Static_assert((BOARD_MASK(BOARD_OPEN) | BOARD_MASK(BOARD_CLOSED) | BOARD_MASK(BOARD_OBSTACLE) |
                BOARD_MASK(BOARD_CUTOFF) | BOARD_MASK(BOARD_PROOF)) ==
               BOARD_MASK(BOARD_OPEN) + BOARD_MASK(BOARD_CLOSED) + BOARD_MASK(BOARD_OBSTACLE) +
               BOARD_MASK(BOARD_CUTOFF) + BOARD_MASK(BOARD_PROOF), "Overlapping signal reservations");

#endif
