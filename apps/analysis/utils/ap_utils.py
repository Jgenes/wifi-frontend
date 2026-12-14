from django.db.models import Count
from apps.collector.models import RADIUSRecord
from apps.analysis.models import AccessPoint

def get_ap_for_device(mac_hash: str, start_time, end_time, user_hash=None):
    """
    Returns (ap_identifier, AccessPoint instance) for a device in a time window.
    Chooses the AP with the most RADIUS records during that period.
    """
    qs = RADIUSRecord.objects.filter(
        mac_hash=mac_hash,
        timestamp__gte=start_time,
        timestamp__lte=end_time
    )
    if user_hash:
        qs = qs.filter(user_hash=user_hash)

    # Group by called_station_id, count occurrences
    ap_counts = (
        qs.values('called_station_id')
        .annotate(cnt=Count('id'))
        .filter(called_station_id__isnull=False)
        .exclude(called_station_id='')
        .order_by('-cnt')
    )

    if not ap_counts:
        return '', None

    ap_id = ap_counts[0]['called_station_id']
    # Get or create AccessPoint
    ap, _ = AccessPoint.objects.get_or_create(
        ap_id=ap_id,
        defaults={
            'ap_name': ap_id,
            'is_active': True,
        }
    )
    return ap_id, ap