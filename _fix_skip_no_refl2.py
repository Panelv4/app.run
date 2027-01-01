path = "audit_studio/xss.py"
src = open(path).read()

old = '''                reflected = self._probe_reflecting_params(ep)
                preconfirmed = set(reflected)
                if not reflected:
                    # The endpoint did not reflect any common parameter name.
                    # Probing all global params for write-points here would cost
                    # max_global_params_per_endpoint extra requests per endpoint
                    # for no likely gain: a page that reflects none of the
                    # common names is very unlikely to be a write point for
                    # cross-endpoint parameters either. Skip the expensive
                    # global-param write-point scan and move on.
                    self.state.log_activity(
                        f"no reflection on {ep.path}; skipping global param probe",
                        \"info\")
                    continue
                extras = [p for p in global_params if p not in preconfirmed]
                cap = self.config.max_global_params_per_endpoint
                if cap and len(extras) > cap:
                    extras = extras[:cap]
                candidates = list(reflected) + extras
                if not candidates:
                    candidates = list(COMMON_PARAMS)[:20]'''

new = '''                reflected = self._probe_reflecting_params(ep)
                preconfirmed = set(reflected)
                # When the query-vector probe found no reflection, the endpoint
                # is very unlikely to be a query write-point for cross-endpoint
                # params. We still keep global params as candidates so the
                # header vector can be write-point-probed (headers are not
                # tested by the query probe), but skip the expensive query
                # write-point check for each global param.
                skip_query_wp = not reflected
                extras = [p for p in global_params if p not in preconfirmed]
                cap = self.config.max_global_params_per_endpoint
                if cap and len(extras) > cap:
                    extras = extras[:cap]
                candidates = list(reflected) + extras
                if not candidates:
                    candidates = list(COMMON_PARAMS)[:20]'''

assert src.count(old) == 1, f"expected 1 match, got {src.count(old)}"
src = src.replace(old, new)

# Now modify the confirmed-vectors loop to skip query write-point checks
# when skip_query_wp is set.
old2 = '''            # ---- Phase 2: injection on confirmed write-point vectors ----
            confirmed: Dict[str, set] = {}
            for param in candidates:
                vecs = set(self._applicable_vectors(ep, param))
                if not self.config.write_point_filter:
                    confirmed[param] = vecs
                    continue
                confirmed_vecs: set = set()
                for vec in vecs:
                    if param in preconfirmed and vec == self._applicable_vectors(ep, param)[0]:
                        # Reflection probe already confirmed the primary vector.
                        confirmed_vecs.add(vec)
                        continue
                    if self._is_write_point(ep, param, vec):
                        confirmed_vecs.add(vec)'''

new2 = '''            # ---- Phase 2: injection on confirmed write-point vectors ----
            confirmed: Dict[str, set] = {}
            for param in candidates:
                vecs = set(self._applicable_vectors(ep, param))
                if not self.config.write_point_filter:
                    confirmed[param] = vecs
                    continue
                confirmed_vecs: set = set()
                for vec in vecs:
                    if param in preconfirmed and vec == self._applicable_vectors(ep, param)[0]:
                        # Reflection probe already confirmed the primary vector.
                        confirmed_vecs.add(vec)
                        continue
                    # Skip the query write-point check when the reflection
                    # probe found nothing: an endpoint that reflects none of
                    # the common names is very unlikely to be a query write
                    # point. Header vectors are still checked (the probe only
                    # tests the query vector).
                    if skip_query_wp and vec == "query":
                        continue
                    if self._is_write_point(ep, param, vec):
                        confirmed_vecs.add(vec)'''

assert src.count(old2) == 1, f"expected 1 match for old2, got {src.count(old2)}"
src = src.replace(old2, new2)

open(path, "w").write(src)
print("patched xss.py: skip query write-point check when no reflection, keep header vector")
