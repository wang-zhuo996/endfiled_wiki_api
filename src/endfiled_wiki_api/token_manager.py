import requests
import time
import json
import hmac
import hashlib 
from urllib.parse import urlparse

from .encrypt import DeviceFingerprintGenerator
from . import ORGANIZATION,PUBLIC_KEY,HEADERS

class TokenManager:
    """
    Token管理类，用于管理用户登录状态和获取用户信息。
    """

    def __init__(self,did:str = ""):
        self._token:str = ""
        self._did:str = did
        if self._did == "":
            res = DeviceFingerprintGenerator(ORGANIZATION,PUBLIC_KEY).send_to_server("https://wiki.skland.com/endfield/catalog")
            if res.get("code") == 1100:
                self._did ="B" + res.get("detail").get("deviceId")
        if self._token == "":
            self._token = self._get_token()
            
    def _get_token(self):
        header = HEADERS.copy()
        header.update({"Did":self._did})
        res = requests.get("https://zonai.skland.com/web/v1/auth/refresh",headers=header)
        if res.status_code == 200:
            if res.json().get("code") == 0:
                return res.json().get("data").get("token")
            if res.json().get("code") == 10001:
                raise ConnectionRefusedError("设备信息无效")
        raise ConnectionRefusedError("无法获取token")
    
    def request(self,url:str,method:str = "get"):
        """
        自动token流程请求
        
        注意：此函数仅测试过get方法token流程，其他方法暂未测试

        Args:
            url (str): _description_
            method (str, optional): _description_. Defaults to "get".
        """
        req_method = None
        match method:
            case "get":
                parsed = urlparse(url)
                # url_path = urlunparse(
                #     ParseResult(
                #         scheme='',
                #         netloc='',
                #         path=parsed.path or '/',
                #         params=parsed.params, 
                #         query=parsed.query,
                #         fragment=parsed.fragment
                #     )
                # )
                # url_args = urlunparse(
                #     ParseResult(
                        
                #     )
                # )
                timestamp = str(int(time.time()))
                encrypted_sha_str = parsed.path + parsed.query + timestamp + json.dumps(
                    {
                        "platform":"3",
                        "timestamp":timestamp,
                        "dId":self._did,
                        "vName":"1.0.0"
                    },separators=(",",":")
                )
                sha256_data = hmac.HMAC(self._token.encode("utf-8"),encrypted_sha_str.encode("utf-8"),digestmod="sha256").digest().hex()
                sign = hashlib.md5(sha256_data.encode('utf-8')).digest().hex()
                req_method = getattr(requests,"get")
        if req_method is not None:
            header = HEADERS
            header.update({"Did":self._did,"Sign":sign,"Timestamp":timestamp,"Vname":"1.0.0","Platform":"3"})
            res = req_method(url,headers=header)
            
        if res.status_code == 200:
            return res.json()
        raise ConnectionRefusedError("数据校验请求失败")
        
          