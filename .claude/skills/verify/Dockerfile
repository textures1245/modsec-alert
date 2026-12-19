# Verification box for install-modsec-patch.sh: stock OWASP CRS nginx image +
# python3 (needed by the patch's retire/audit) + a 200-everything stub backend.
# Built once and cached (verify.sh image); a box then starts in ~6s.
FROM owasp/modsecurity-crs:nginx
USER root
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/*
# Docker Desktop kernels set fs.protected_regular: root (the installer's nginx -t)
# cannot open a pid file in sticky /tmp owned by nginx. Keep the pid in a
# non-sticky dir nginx owns.
RUN mkdir -p /run/nginx && chown nginx:nginx /run/nginx \
 && sed -i 's#/tmp/nginx.pid#/run/nginx/nginx.pid#' /etc/nginx/nginx.conf /etc/nginx/templates/nginx.conf.template
COPY stub-backend.py /opt/verify/stub-backend.py
USER nginx
