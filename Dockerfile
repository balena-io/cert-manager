FROM certbot/dns-cloudflare:v5.11.0@sha256:34ff7178615b444b6b7d5fe5e69c760c15fa5eaf138a0e3931542c2bc28a5a54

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
