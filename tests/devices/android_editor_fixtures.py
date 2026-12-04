"""Synthetic Android editor inventory; no device identifiers or cloud access."""

import json

_OK = {"meta": {"code": 200}}
_SERIAL = "CAM123"
_KEY = "PV(productId=MODEL, version=V1)"
_RESOURCE = {
    "deviceSerial": _SERIAL,
    "resourceIdentifier": "Video",
    "localIndex": 1,
    "resourceType": 50,
    "resourceId": "opaque:1",
}


def editor_page(flags=None, domains=(), *, category="BatteryCamera", subcategory="EB3"):
    return {
        **_OK,
        "page": {"hasNext": False},
        "deviceInfos": [
            {
                "deviceSerial": _SERIAL,
                "deviceCategory": category,
                "deviceSubCategory": subcategory,
                "deviceType": "MODEL",
                "version": "V1",
                "supportExt": json.dumps({"274": 2} if flags is None else flags),
            }
        ],
        "resourceInfos": [_RESOURCE],
        "PRODUCTS_INFO": {
            _KEY: {
                "profile": {
                    "resources": [
                        {"identifier": "Video", "localIndex": ["1"], "domains": list(domains)}
                    ]
                }
            }
        },
    }


def profile_domain(name, prop, access="rw"):
    return {"identifier": name, "props": [{"identifier": prop, "access": access}]}


def human_editor_replies(*, time_lapse=False):
    domains = [profile_domain("HumanDetection", "LongStayTime")]
    if time_lapse:
        domains.append(profile_domain("BatCustomSpecial", "TimeLapseMode", "r"))
    app_id = "app_example$:$FULL"
    return [
        editor_page({"682": 1}, domains),
        {
            **_OK,
            "data": {
                "nativeList": [{"id": app_id, "loadStatus": 1}],
                "abilityConfigs": [
                    {
                        "appId": app_id,
                        "abilityList": [{"abilityKey": "support_human_long_stay_time"}],
                    }
                ],
            },
        },
    ]
