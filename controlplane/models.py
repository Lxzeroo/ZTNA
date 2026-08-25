"""
Deliberately the SMALLEST model set that could work.

Users, Devices, Sessions, Access Policies, Network Context, Risk history,
and the Audit Log are NOT modeled here as Django ORM tables -- they
already live somewhere authoritative (idp/users_db.py, idp/device_registry.py,
common/token_store.py + common/revocation.py, pdp/policies.json,
common/network_context.py, common/risk_engine.py, common/audit_log.py,
all via common/storage.py's shared backend) and controlplane/views.py
reads/writes them there directly. Duplicating any of that into a second,
Django-only table would create two sources of truth that could disagree
-- exactly what the brief's Phase 15 explicitly warns against.

SecurityEventSimulation is the one thing that's genuinely new: a record
of a simulation the CONTROL PLANE itself initiated (nothing else in the
project creates these), so it's the one place Django owning the table is
correct rather than a duplication.
"""
from django.db import models


class SecurityEventSimulation(models.Model):
    STATUS_CHOICES = [
        ("running", "Running"),
        ("completed", "Completed"),
        ("failed", "Failed"),
    ]

    simulation_id = models.CharField(max_length=32, unique=True)
    kind = models.CharField(max_length=64)
    label = models.CharField(max_length=128, blank=True)
    target_username = models.CharField(max_length=64, blank=True)
    target_device_id = models.CharField(max_length=128, blank=True)
    target_resource = models.CharField(max_length=64, blank=True)
    params_json = models.JSONField(default=dict, blank=True)
    result_json = models.JSONField(default=dict, blank=True)
    response = models.CharField(max_length=128, blank=True)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default="running")
    error = models.TextField(blank=True)
    started_at = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    started_by = models.CharField(max_length=64, blank=True)

    class Meta:
        ordering = ["-started_at"]

    def __str__(self):
        return f"{self.kind} [{self.simulation_id}] ({self.status})"
