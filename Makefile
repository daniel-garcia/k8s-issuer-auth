IMAGE ?= ghcr.io/daniel-garcia/k8s-issuer-auth
TAG   ?= latest

.PHONY: build image push helm-server helm-client clean

build:
	CGO_ENABLED=0 go build -o bin/server ./cmd/server
	CGO_ENABLED=0 go build -o bin/client ./cmd/client

image:
	docker build -t $(IMAGE):$(TAG) .

push: image
	docker push $(IMAGE):$(TAG)

helm-server:
	helm upgrade --install k8s-issuer-auth-server charts/server \
		--set image.repository=$(IMAGE) \
		--set image.tag=$(TAG)

helm-client:
	helm upgrade --install k8s-issuer-auth-client charts/client \
		--set image.repository=$(IMAGE) \
		--set image.tag=$(TAG)

clean:
	rm -rf bin/
