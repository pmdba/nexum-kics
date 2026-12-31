resource "aws_subnet" "unrelated" {
  vpc_id = "vpc"
}

resource "google_compute_router" "router" {
  name = "router"
  network = "network"
}
