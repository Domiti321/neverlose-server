# Pasul 1: Compilare
FROM rust:1.75-slim as builder
WORKDIR /app
COPY . .
RUN cargo build --release

# Pasul 2: Rulare (imagine mică)
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y libssl-dev ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/neverlose-server .
# Dacă ai foldere cu setări sau migrații, copiază-le și pe ele:
# COPY --from=builder /app/migrations ./migrations 

CMD ["./neverlose-server"]