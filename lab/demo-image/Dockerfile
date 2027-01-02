FROM busybox:1.38.0
ARG VERSION
# MODE=ok serves HTTP; MODE=crash exits immediately (tests rollback of a crashing release)
ARG MODE=ok
RUN mkdir /www && echo "patchsight demo $VERSION" > /www/index.html \
 && if [ "$MODE" = crash ]; then printf '#!/bin/sh\necho demo crashes on purpose >&2\nexit 1\n' > /start.sh; \
    else printf '#!/bin/sh\nexec httpd -f -p 8080 -h /www\n' > /start.sh; fi \
 && chmod +x /start.sh
LABEL org.opencontainers.image.version=$VERSION
EXPOSE 8080
CMD ["/start.sh"]
