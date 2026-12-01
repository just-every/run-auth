-- Counts at each observed millisecond preserve exact monthly percentiles.
CREATE TABLE auth_protocol_latency (
  month TEXT NOT NULL,
  endpoint TEXT NOT NULL,
  duration_ms INTEGER NOT NULL CHECK (duration_ms >= 0),
  samples INTEGER NOT NULL CHECK (samples > 0),
  PRIMARY KEY (month, endpoint, duration_ms)
);
