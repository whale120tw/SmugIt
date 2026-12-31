vcl 4.1;

backend default {
    .host = "backend";
    .port = "9000";
}

sub vcl_recv {
    # keep it simple; caching behaviour is enough to demonstrate poisoning
    return (hash);
}
