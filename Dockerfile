FROM golang:1.17
WORKDIR /go/src/app
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN go install
CMD ["google-location-sync"]
