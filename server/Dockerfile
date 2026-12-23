# Three images, each pinned by digest, not tag (a tag can be moved to different bytes):
#   - build: Deno's Debian image, which has a shell, caches the dependencies;
#   - deno: Deno's distroless image of the SAME release, used only for its /bin/deno and /tini;
#   - runtime: Google's distroless cc, which is what Deno's distroless image is built on, at a newer digest.
# Deno's own distroless 2.9.8 froze its base on 2026-10-21 and carries a zlib with two fixable Highs; Deno does not
# link zlib (its binary needs only glibc and libgcc), and the newer base ships without the finding. So the binary is
# Deno's, unchanged, and only the OS layer is fresher. Distroless has no shell and no package manager, so the image
# scan has far less to find, and `fly ssh console` into the DS has no shell.
# ⚠️ Move the build and deno lines together (the same Deno release), and CI's deno-version (.github/workflows/test.yml) with
# them. Move the runtime digest forward when the image gate finds a fixable High or Critical in it.
FROM denoland/deno:debian-2.9.8@sha256:a0d88a7fcbd44f062cba2748e19df67d30290ad12aa203c7c1e0b12462c483f0 AS build

WORKDIR /app
COPY core/ core/
COPY schema/ schema/
COPY server/ server/

WORKDIR /app/server
# --frozen: every dependency must match deno.lock, or the build fails.
ENV DENO_DIR=/deno-dir/
RUN deno cache --frozen src/index.ts

FROM denoland/deno:distroless-2.9.8@sha256:88882a0c54683c0953cdc26684e02111aa93c1f66e8c489900281ae4a3f5c8ad AS deno

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:147226966a55b5d45e282d5c504872f2b0abcc2ef2a3a7eba44f8e175f872bdd

COPY --from=deno /bin/deno /bin/deno
COPY --from=deno /tini /tini
# The nonroot image's user (uid 65532) owns the dependency cache; nothing runs as root.
COPY --from=build --chown=65532:65532 /deno-dir/ /deno-dir/
COPY --from=build /app/ /app/
ENV DENO_DIR=/deno-dir/ DENO_USE_CGROUPS=1
# What /health tells every caller it runs (server/src/health.ts): the release number and the git tree hash of
# core/, schema/ and server/ at the deployed commit. Stamped by scripts/deploy.sh; empty is "unstamped".
ARG DS_BUILD_VERSION=""
ARG DS_SOURCE_TREES=""
ENV DS_BUILD_VERSION=${DS_BUILD_VERSION} DS_SOURCE_TREES=${DS_SOURCE_TREES}
WORKDIR /app/server
USER 65532:65532
ENTRYPOINT ["/tini", "--", "/bin/deno"]
CMD ["run", "--frozen", "--cached-only", "--allow-net", "--allow-env", "--allow-read", "src/index.ts"]
