FROM certbot/dns-cloudflare:v5.12.1@sha256:bdc6f1fc86e60a534cafb5720b507b1534445662b900e8265a1fb293bd5d97fc

# hadolint ignore=DL3018
RUN apk add --no-cache \
	aws-cli \
	bash \
	curl \
	gettext \
	jq \
	openssh \
	lockfile-progs \
	minio-client \
	&& apk add --no-cache --upgrade \
		ca-certificates \
		ca-certificates-bundle

WORKDIR /etc/letsencrypt

COPY entry.sh /usr/local/bin/

COPY _jwks.sh _keyid.sh *.json /opt/

ENTRYPOINT ["/bin/bash"]

CMD [ "-c", "/usr/local/bin/entry.sh" ]
