FROM postgres:19-alpine@sha256:cac45fb483caee3668946088a1c0532db89d5285c28dbfeac889b4068296e06f
RUN apk add --no-cache su-exec 'krb5-libs>=1.22.3-r0' 'libxml2>=2.13.9-r3' 'libxslt>=1.1.43-r4' \
    && test -x /sbin/su-exec \
    && rm -f /usr/local/bin/gosu /usr/local/bin/su-exec \
    && sed -i 's/exec gosu postgres /exec \/sbin\/su-exec postgres /' /usr/local/bin/docker-entrypoint.sh \
    && grep -q 'exec /sbin/su-exec postgres ' /usr/local/bin/docker-entrypoint.sh
