# Extra makefile for the vendored Mbed TLS library build (see top-level Makefile).
#
# The release tarball ships every generated source, and GEN_FILES is left unset,
# so upstream never regenerates them. Its Makefile still names the generator
# script as an order-only prerequisite; that script is not vendored (it is
# Python, and nothing here runs it). An empty rule satisfies make without it.
../framework/scripts/generate_ssl_debug_helpers.py: ;
