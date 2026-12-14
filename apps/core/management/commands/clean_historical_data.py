from django.core.management.base import BaseCommand
from django.db import models
from apps.analysis.models import Session, FlowFeatures
from apps.collector.models import ConnectionRecord

class Command(BaseCommand):
    help = 'Clean invalid data: negative counters, impossible timestamps'

    def handle(self, *args, **options):
        # Fix negative bytes/packets in Session
        session_fixed = 0
        session_fixed += Session.objects.filter(bytes_up__lt=0).update(bytes_up=0)
        session_fixed += Session.objects.filter(bytes_down__lt=0).update(bytes_down=0)
        session_fixed += Session.objects.filter(packets_up__lt=0).update(packets_up=0)
        session_fixed += Session.objects.filter(packets_down__lt=0).update(packets_down=0)
        self.stdout.write(f"Fixed {session_fixed} negative counters in Session")

        # Fix negative bytes/packets in ConnectionRecord
        conn_fixed = 0
        conn_fixed += ConnectionRecord.objects.filter(orig_bytes__lt=0).update(orig_bytes=0)
        conn_fixed += ConnectionRecord.objects.filter(resp_bytes__lt=0).update(resp_bytes=0)
        conn_fixed += ConnectionRecord.objects.filter(orig_pkts__lt=0).update(orig_pkts=0)
        conn_fixed += ConnectionRecord.objects.filter(resp_pkts__lt=0).update(resp_pkts=0)
        self.stdout.write(f"Fixed {conn_fixed} negative counters in ConnectionRecord")

        # Fix negative values in FlowFeatures
        flow_fixed = 0
        flow_fixed += FlowFeatures.objects.filter(bytes_total__lt=0).update(bytes_total=0)
        flow_fixed += FlowFeatures.objects.filter(packets_total__lt=0).update(packets_total=0)
        flow_fixed += FlowFeatures.objects.filter(duration__lt=0).update(duration=0)
        self.stdout.write(f"Fixed {flow_fixed} negative values in FlowFeatures")

        # Fix end_time < start_time in Session
        bad_sessions = Session.objects.filter(end_time__isnull=False, end_time__lt=models.F('start_time'))
        count = bad_sessions.update(end_time=None, duration=None)
        self.stdout.write(f"Fixed {count} sessions with end_time before start_time")

        # Note: duration is already set by the pipeline; no automatic recalculation needed.
        self.stdout.write(self.style.SUCCESS("Data cleaning completed."))