#!/usr/bin/env python3 -u -X dev -W always

import sys
import json
import hashlib
import time
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET

LOGIN_SID_ROUTE = "/login_sid.lua?version=2"


class LoginState:
    def __init__(self, challenge: str, blocktime: int):
        self.challenge = challenge
        self.blocktime = blocktime
        self.is_pbkdf2 = challenge.startswith("2$")


def get_sid(box_url: str, username: str, password: str) -> str:
    """Get a sid by solving the PBKDF2 (or MD5) challenge-response
    process."""
    try:
        state = get_login_state(box_url)
    except Exception as ex:
        raise Exception("failed to get challenge") from ex

    if state.is_pbkdf2:
        print("PBKDF2 supported")
        challenge_response = calculate_pbkdf2_response(state.challenge, password)
    else:
        print("Falling back to MD5")
        challenge_response = calculate_md5_response(state.challenge, password)

    if state.blocktime > 0:
        print(f"Waiting for {state.blocktime} seconds...")
        time.sleep(state.blocktime)

    try:
        sid = send_response(box_url, username, challenge_response)
    except Exception as ex:
        raise Exception("failed to login") from ex
    if sid == "0000000000000000":
        raise Exception("wrong username or password")
    return sid


def get_login_state(box_url: str) -> LoginState:
    """Get login state from FRITZ!Box using login_sid.lua?version=2"""
    url = box_url + LOGIN_SID_ROUTE
    http_response = urllib.request.urlopen(url)
    r = http_response.read()
    xml = ET.fromstring(r)
    challenge = xml.find("Challenge").text
    blocktime = int(xml.find("BlockTime").text)
    return LoginState(challenge, blocktime)


def calculate_pbkdf2_response(challenge: str, password: str) -> str:
    """Calculate the response for a given challenge via PBKDF2"""
    challenge_parts = challenge.split("$")
    # Extract all necessary values encoded into the challenge
    iter1 = int(challenge_parts[1])
    salt1 = bytes.fromhex(challenge_parts[2])
    iter2 = int(challenge_parts[3])
    salt2 = bytes.fromhex(challenge_parts[4])
    # Hash twice, once with static salt...
    hash1 = hashlib.pbkdf2_hmac("sha256", password.encode(), salt1, iter1)
    # Once with dynamic salt.
    hash2 = hashlib.pbkdf2_hmac("sha256", hash1, salt2, iter2)
    return f"{challenge_parts[4]}${hash2.hex()}"


def calculate_md5_response(challenge: str, password: str) -> str:
    """Calculate the response for a challenge using legacy MD5"""
    response = challenge + "-" + password
    # the legacy response needs utf_16_le encoding
    response = response.encode("utf_16_le")
    md5_sum = hashlib.md5()
    md5_sum.update(response)
    response = challenge + "-" + md5_sum.hexdigest()
    return response


def send_response(box_url: str, username: str, challenge_response: str) -> str:
    """Send the response and return the parsed sid. raises an Exception on
    error"""
    # Build response params
    post_data_dict = {"username": username, "response": challenge_response}
    post_data = urllib.parse.urlencode(post_data_dict).encode()
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    url = box_url + LOGIN_SID_ROUTE
    # Send response
    http_request = urllib.request.Request(url, post_data, headers)
    http_response = urllib.request.urlopen(http_request)
    r = http_response.read()
    # Parse SID from resulting XML.
    xml = ET.fromstring(r)
    return xml.find("SID").text


def main():
    url = "http://192.168.178.1"
    username = "fritz6081"
    with open("password.txt", "r") as f:
        password = f.readlines()[0].strip()

    sid = get_sid(url, username, password)
    print(f"Successful login for user: {username}")
    print(f"sid: {sid}")

    # http_response = urllib.request.urlopen(url+'/data.lua?sid='+sid)
    # json_data = json.loads(http_response.read())
    # print(type(json_data))
    # with open('data.json', 'w') as f:
    #     json.dump(json_data, f)

    # r = urllib.request.urlopen(url+'/data.lua?sid='+sid+'&dev=Apple%20TV&page=edit_device')
    # print(r.read())

    headers = {"Authorization": "AVM-SID " + sid, "Content-Type": "application/json"}

    # GET /api/v0/landevice/landevice/landevice507
    #   -> user_UIDs

    http_request = urllib.request.Request(
        url + "/api/v0/landevice/landevice/landevice507", headers=headers
    )
    http_response = urllib.request.urlopen(http_request)
    json_data = json.loads(http_response.read())
    user_id = json_data["user_UIDs"]

    if user_id:
        print("Unblocking device ...")
        data = b'{"filter_profile_UID":"filtprof1","disallowed":"0"}'
        http_request = urllib.request.Request(
            url + f"/api/v0/user/user/{user_id}",
            data=data,
            headers=headers,
            method="PUT",
        )
        http_response = urllib.request.urlopen(http_request)
        # print(http_response.read())
    else:
        print("Blocking device ...")
        data = b'{"disallowed":"1","filter_profile_UID":"filtprof1","landeviceUID":"landevice507","type":"1"}'
        http_request = urllib.request.Request(
            url + "/api/v0/user/user", data=data, headers=headers, method="POST"
        )
        http_response = urllib.request.urlopen(http_request)
        # print(http_response.read())

    http_response = urllib.request.urlopen(url + "/login_sid.lua?logout=" + sid)

if __name__ == "__main__":
    main()

# POST /api/v0/user/user HTTP/1.1 {"disallowed":"1","filter_profile_UID":"filtprof1","landeviceUID":"landevice507","type":"1"}

# {"filter_profile_UID":"filtprof1","disallowed":"0"}

# POST /api/v0/user/user HTTP/1.1 {"disallowed":"1","filter_profile_UID":"filtprof1","landeviceUID":"landevice507","type":"1"}

# PUT https://fritz.box/api/v0/user/user/user1689 {"filter_profile_UID":"filtprof1","disallowed":"0"}

# Each time we block/unblock a device, it gets assigned a new user.


# GET /api/v0/user HTTP/1.1

# {
#     "user": [
#         {
#             "filter_profile_UID": "filtprof2",
#             "type": "4",
#             "tickets_in_advance": "0",
#             "disallowed": "0",
#             "UID": "user1652",
#             "name": "(guest)",
#             "landeviceUID": "",
#             "today_time": "0",
#             "ticket_valid": "0"
#         },
#         {
#             "filter_profile_UID": "filtprof1",
#             "type": "3",
#             "tickets_in_advance": "0",
#             "disallowed": "0",
#             "UID": "user1653",
#             "name": "(default)",
#             "landeviceUID": "",
#             "today_time": "36240",
#             "ticket_valid": "0"
#         },
#         {
#             "filter_profile_UID": "filtprof1",
#             "type": "1",
#             "tickets_in_advance": "0",
#             "disallowed": "1",
#             "UID": "user1641",
#             "name": "(landev496)",
#             "landeviceUID": "landevice496",
#             "today_time": "0",
#             "ticket_valid": "0"
#         },
#         {
#             "filter_profile_UID": "filtprof1",
#             "type": "1",
#             "tickets_in_advance": "0",
#             "disallowed": "1",
#             "UID": "user1643",
#             "name": "(landev6871)",
#             "landeviceUID": "landevice6871",
#             "today_time": "0",
#             "ticket_valid": "0"
#         },
#         {
#             "filter_profile_UID": "filtprof1",
#             "type": "1",
#             "tickets_in_advance": "0",
#             "disallowed": "1",
#             "UID": "user1691",
#             "name": "(landev507)",
#             "landeviceUID": "landevice507",
#             "today_time": "0",
#             "ticket_valid": "0"
#         }
#     ]
# }

# rrd ... round robin database ?!

# Obtain user id
#
# GET /api/v0/landevice/landevice/landevice507
#   -> user_UIDs

# Block device
#
# POST /api/v0/user/user {"disallowed":"1","filter_profile_UID":"filtprof1","landeviceUID":"landevice507","type":"1"}

# GET /api/v0/user/user/user1692 -> read state

# Unblock device
#
# PUT /api/v0/user/user/user1692 {"filter_profile_UID":"filtprof1","disallowed":"0"} to unblock device
