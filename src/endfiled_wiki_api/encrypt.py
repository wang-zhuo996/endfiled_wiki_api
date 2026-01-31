import json
import time
import hashlib
import uuid
import base64
import struct
import io
import os
import zlib
import gzip
from typing import Dict, Any, Optional
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.backends import default_backend
from Crypto.Cipher import DES, AES
from Crypto.Util.Padding import pad
import requests
import random

from endfiled_wiki_api import confusion_config_path

class DeviceFingerprintGenerator:
    """
    模拟数美（Shumei）设备指纹Web SDK数据包生成流程的完整类。
    流程：收集数据 -> 计算tn -> 字段混淆(DES) -> GZIP压缩 -> AES加密 -> 生成最终请求。
    """
    
    def __init__(self, organization: str, public_key_pem: str):
        """
        初始化生成器。
        
        :param organization: 组织标识，从 _smConf.organization 获取
        :param public_key_pem: RSA公钥（PEM格式），从 _smConf.publicKey 获取
        """
        self.organization = organization
        self.public_key_pem = self._ensure_pem_format(public_key_pem)
        self.public_key = self._load_public_key()
        
        # 存储中间值
        self._uuid = None
        self._pri_id = None
        self._ep = None
        
        # 混淆配置（基于你提供的 ConfusionInfo.data 简化版）
        # 注意：实际使用时需根据完整配置调整
        self.confusion_config_list:dict = json.loads(confusion_config_path.read_text(encoding='utf-8'))
        
        # 需要保存的字段
        self.smid = None
        self.canvas_fingerprint = None
        self.did = None
    
    def _ensure_pem_format(self, key_str: str) -> str:
        """确保公钥字符串是完整的PEM格式"""
        
        if "-----BEGIN PUBLIC KEY-----" in key_str:
            return key_str
        return f"-----BEGIN PUBLIC KEY-----\n{key_str}\n-----END PUBLIC KEY-----"
    
    def _load_public_key(self):
        """加载RSA公钥"""
        return serialization.load_pem_public_key(
            self.public_key_pem.encode('utf-8'),
            backend=default_backend()
        )
    
    def _get_smid(self)->str:
        """获取smid"""
        if self.smid is None:
            _uuid = str(uuid.uuid4() )
            def format_time():
                local_time = time.localtime()    
                return f"{local_time.tm_year:04d}{local_time.tm_mon:02d}{local_time.tm_mday:02d}{local_time.tm_hour:02d}{local_time.tm_min:02d}{local_time.tm_sec:02d}"
            
            _temp = format_time() + hashlib.md5(_uuid.encode('utf-8')).hexdigest() + "00"
            self.smid = _temp + hashlib.md5(_temp.encode('utf-8')).hexdigest()[:14]
        return self.smid
    
    def _get_canvas_fingerprint(self)->str:
        """获取canvas_fingerprint"""
        if self.canvas_fingerprint is None:
            self.canvas_fingerprint = int(random.random() * 0xFFFFFFFF).to_bytes(4, byteorder='big').hex()
        return self.canvas_fingerprint

    def _debug_set_predata(self,_uuid:str=None,_pri_id:str=None,_ep:str=None):
        self._uuid = _uuid
        self._pri_id = _pri_id
        self._ep = _ep
    
    def generate_uuid(self) -> str:
        """生成v4 UUID（模拟 _0xc602a3 函数）"""
        self._uuid = str(uuid.uuid4())
        return self._uuid
    
    def generate_pri_id(self, uuid_str: str = None) -> str:
        """
        生成priId：UUID的MD5哈希前16位（模拟 _0x389364['md5'](uuid)['slice'](0, 16)）
        """
        if uuid_str is None:
            if self._uuid is None:
                self.generate_uuid()
            uuid_str = self._uuid
        
        md5_hash = hashlib.md5(uuid_str.encode()).hexdigest()
        self._pri_id = md5_hash[:16]
        return self._pri_id
    
    def generate_ep(self, uuid_str: str = None) -> str:
        """
        生成ep参数：RSA加密UUID -> 转十六进制 -> Base64编码
        完全模拟前端流程
        """
        if uuid_str is None:
            if self._uuid is None:
                self.generate_uuid()
            uuid_str = self._uuid
        # 1. RSA加密 (PKCS1v15填充)
        padding_uuid_str = b"\x00\x02" + os.urandom(89) +b"\x00" + uuid_str.encode('utf-8')
        
        m = int.from_bytes(padding_uuid_str, byteorder="big")
        
        n = self.public_key.public_numbers().n
        e = self.public_key.public_numbers().e
        
        
        # 2. 转换为十六进制字符串（确保长度为偶数）
        c = pow(m, e, n)
        hex_c = hex(c)[2:]
        if len(hex_c) % 2 == 1:
            hex_c = "0" + hex_c
        
        # 3. 对十六进制数据进行Base64编码
        encode_bytes = bytes.fromhex(hex_c)
        self._ep = base64.b64encode(encode_bytes).decode('utf-8')
        return self._ep
    
    def _0x30b2eb(self, data_obj: Dict) -> str:
        """
        计算tn校验值（完全模拟JS函数 _0x30b2eb）
        关键：对数字值乘以10000后处理，对所有键排序
        """
        def _inner_recursive(value):
            # 处理普通对象/字典
            if isinstance(value, dict):
                parts = []
                # 关键：按键名排序
                for key in sorted(value.keys()):
                    val = value[key]
                    if isinstance(val, (int, float)):
                        # 数字乘以 0x2710 (10000) 后转为字符串递归处理
                        processed = _inner_recursive(str(int(val * 10000)))
                    else:
                        processed = _inner_recursive(val)
                    parts.append(processed)
                return ''.join(parts)
            else:
                # 非字典类型，直接转为字符串
                return str(value) if value is not None else ''
        
        # 1. 递归处理得到规范化字符串
        normalized_str = _inner_recursive(data_obj)
        # 2. 计算MD5
        m = hashlib.md5()
        m.update(normalized_str.encode('utf-8'))
        return m.hexdigest()
    
    def des_encrypt_js(self,key: str, data: str, encrypt_mode: bool = True, use_cbc: bool = False, iv: str = '', padding_mode: int = 0) -> bytes:
        """
        模拟JS _0x3d234c['DES'] 函数的核心加密/解密逻辑。
        
        :param key: 密钥字符串 (8字节，或自动处理)
        :param data: 待处理的数据字符串
        :param encrypt_mode: True=加密(对应JS的0x1), False=解密(对应JS的0x0)
        :param use_cbc: 是否使用CBC模式 (True对应JS的0x1, False对应JS的0x0)
        :param iv: CBC模式的初始向量字符串
        :param padding_mode: 填充模式 (0: 无/Zero, 1: PKCS#7, 2: 特定填充)
        :return: 加密或解密后的字节数据
        """
        # 1. 处理密钥：确保为8字节 (DES标准)
        key_bytes = key.encode('utf-8')[:8]
        if len(key_bytes) < 8:
            # 如果密钥不足8字节，用空字节填充（常见做法）
            key_bytes = key_bytes.ljust(8, b'\0')
        
        # 2. 处理数据
        data_bytes = data.encode('utf-8')
        
        # 3. 根据JS的padding_mode处理填充
        # JS中，padding_mode=0时，会附加8个\x00字节（Zero Padding到8的倍数）
        if padding_mode == 0:
            # Zero Padding: 填充到8的倍数
            pad_len = 8 - (len(data_bytes) % 8)
            if pad_len != 8:  # 如果已经是8的倍数，JS中似乎也会添加8个\x00？这里逻辑需验证。
                data_bytes += b'\x00' * pad_len
        elif padding_mode == 1:
            # PKCS#7 Padding (JS中的0x1)
            data_bytes = pad(data_bytes, DES.block_size, style='pkcs7')
        # 其他padding_mode情况可以根据需要添加
        
        # 4. 选择模式和创建密码器
        if use_cbc:
            # CBC模式
            iv_bytes = iv.encode('utf-8')[:8].ljust(8, b'\0')
            cipher = DES.new(key_bytes, DES.MODE_CBC, iv=iv_bytes)
        else:
            # ECB模式 (混淆函数调用时 use_cbc=False)
            cipher = DES.new(key_bytes, DES.MODE_ECB)
        
        # 5. 执行加密或解密
        if encrypt_mode:
            result = cipher.encrypt(data_bytes)
        else:
            result = cipher.decrypt(data_bytes)
            # 如果是解密，可能需要去除Zero Padding
            if padding_mode == 0:
                # 去除末尾的零字节
                result = result.rstrip(b'\x00')
        
        return base64.b64encode(result).decode('utf-8')
    
    def apply_confusion(self, data_obj: Dict , protocol:int = 102) -> Dict:
        """应用字段混淆和加密"""
        result = {}
        confusion_config:dict = {}
        for config in self.confusion_config_list:
            if config['Protocol'] == protocol:
                # 混淆配置
                # print(config)
                confusion_config = config.get('ConfusionInfo',{}).get("data")
            
        for field_name, field_value in data_obj.items():
            if confusion_config:
                field_conf = confusion_config.get(field_name)
            
            if field_conf and field_conf.get('is_encrypt') == 1:
                # 需要DES加密的字段
                if field_value is not None and field_value != '':
                    encrypted_value = self.des_encrypt_js(
                        field_conf['key'],
                        str(field_value), 
                        True,
                        False,
                    )
                    new_field_name = field_conf['obfuscated_name']
                    result[new_field_name] = encrypted_value
            else:
                # 不加密的字段
                new_field_name = field_conf['obfuscated_name'] if field_conf else field_name
                # 名称混淆白名单
                if field_name in ["version","smid","protocol"]:
                    result[field_name] = field_value
                else:
                    result[new_field_name] = field_value
        
        return result
    
    def aes_encrypt_ecb(self, data_bytes: bytes, key_str: str) -> bytes:
        """
        精确模拟前端 _0x3d234c['aesEncrypt'] 函数的行为。
        模式：AES-128-CBC, IV: b'0102030405060708', ZeroPadding。
        
        :param data: 待加密数据，可以是字典或字符串。如果是字典，会先 JSON 序列化。
        :param key_str: 密钥字符串，即 priId (16个字符，如 'e4d7f1b4ed2e42d1')
        :return: 加密后字节的十六进制字符串 (对应 ciphertext.toString())
        """
        # 1. 处理密钥：将字符串转换为16字节的密钥（AES-128）
        key = key_str.encode('utf-8')
        if len(key) != 16:
            raise ValueError(f"密钥长度必须为16字节，当前为 {len(key)} 字节: {key_str}")

        # 2. 固定 IV (与JS代码一致)
        iv = b'0102030405060708'  # 固定值，注意是字节，不是字符串
        if len(iv) != 16:
            # 如果不足16字节，可以按CryptoJS的方式用0填充？但这里看起来正好是16字节的ASCII
            # 实际上 b'0102030405060708' 是16个字节的ASCII数字字符
            pass
        
        # 4. 应用 ZeroPadding。
        #    CryptoJS 的 ZeroPadding 实现是填充到块大小的整数倍，如果已经是整数倍，则填充一个完整块。
        #    这与 pycryptodome 的默认 ZeroPadding 行为一致。
        block_size = AES.block_size
        padding_length = block_size - (len(data_bytes) % block_size)
        # ZeroPadding 使用 \x00 字节填充
        padded_data = data_bytes + (b'\x00' * padding_length)
        
        # 5. 创建 AES-CBC 加密器并执行加密
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
        encrypted_bytes = cipher.encrypt(padded_data)
        
        # 6. 返回十六进制字符串 (对应JS的 ciphertext.toString())
        return encrypted_bytes.hex()
    
    def collect_fingerprint_data(self,url:str="") -> Dict[str, Any]:
        """
        收集设备指纹数据（模拟前端收集逻辑）。
        注意：这是简化版本。在实际使用中，你可能需要：
        1. 通过Selenium执行JS函数获取真实值
        2. 或根据你的测试环境模拟更合理的数据
        """
        # 基础数据（部分来自 _smConf 等配置）
        base_data = {
            "appId": "default",  # 示例值，需替换
            "organization": self.organization,
            "os": "web",
            "version": "3.0.0",
            "sdkver": "3.0.0",
            "box": self.did if self.did else "",  # SMID，需要从环境获取或模拟
            "rtype": "all",
            "smid": self._get_smid(),  # 本地存储的smid，需要模拟或获取
            "subVersion": "1.0.0",
            "time": int(random.random() * 10000),  # 初始化时间
            "protocol": 102,
        }
        
        # 额外指纹数据（模拟值 - 实际使用时应用真实数据）
        extra_data = {
            "plugins": "",
            "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 Edg/144.0.0.0",
            "canvas": self._get_canvas_fingerprint(),  # 4位十六进制，模拟Canvas指纹
            "timezone": -480,  # 时区偏移（分钟）
            "platform": "Win32",
            "url": url,
            "referer": url,
            "res": "2560_1440_24_1",  # 屏幕信息
            "clientSize": "0_0_631_1274_2560_1440_2560_1392",  # 窗口信息
            "status": "0010",  # 环境状态码
            "vpw": str(uuid.uuid4()),
            "svm": int(time.time_ns()/100000), # ms
            "trees": str(uuid.uuid4()), 
            "pmf": int(time.time_ns()/100000), # ms
        }
        
        # 合并数据
        base_data.update(extra_data)
        return base_data
    
    def generate_final_payload(self, url:str,custom_data: Dict = None) -> Dict[str, Any]:
        """
        生成最终的完整请求数据包。
        
        :param custom_data: 可选的自定义数据，会与默认收集的数据合并
        :return: 包含 appId, organization, ep, data, os, encode, compress 的字典
        """
        # 1. 生成UUID, priId, ep
        if self._uuid is None:
            self.generate_uuid()
        if self._pri_id is None:
            self.generate_pri_id()
        if self._ep is None:
            self.generate_ep()
        
        # 2. 收集指纹数据
        fingerprint_data:dict = self.collect_fingerprint_data(url)
        if custom_data:
            fingerprint_data.update(custom_data)
        
        # 3. 计算并添加tn校验值
        fingerprint_data['tn'] = self._0x30b2eb(fingerprint_data)
        
        # 4. 应用字段混淆（DES加密和重命名）
        confused_data = self.apply_confusion(fingerprint_data)
        # sorted_confused_data = {k: confused_data[k] for k in sorted(confused_data.keys())}
        
        # 5. GZIP压缩
        json_str = json.dumps(confused_data, separators=(',', ':'))
        json_bytes = json_str.encode('utf-8')
        
        # 2. 计算原始数据的CRC32和长度（用于尾部）
        crc32 = zlib.crc32(json_bytes) & 0xffffffff
        original_size = len(json_bytes)
        
        # 3. 使用zlib进行deflate压缩，匹配pako的默认参数
        #    wbits = -15 表示原始deflate数据（无头部和尾部）
        #    level = 6? (pako默认可能是6，但需确认。通常-1表示默认)
        compress_obj = zlib.compressobj(
            level=zlib.Z_DEFAULT_COMPRESSION,  # 默认压缩级别
            method=zlib.DEFLATED,
            wbits=-15  # 关键：原始deflate流，无zlib头部
        )
        deflated_data = compress_obj.compress(json_bytes)
        deflated_data += compress_obj.flush()  # 完成压缩
        
        # 4. 构建完整的GZIP字节流
        # 4.1 GZIP头部（10字节）
        #     1F 8B: 魔数
        #     08: 压缩方法 DEFLATE
        #     00: 标志位（无额外标志）
        #     00 00 00 00: MTIME = 0 (关键！前端pako默认可能是0)
        #     00: 额外标志 XFL
        #     255: 操作系统 OS = 255 (未知)
        gzip_header = b'\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03'
        
        # 4.2 压缩数据体（就是上面的deflated_data）
        
        # 4.3 GZIP尾部（8字节）
        #     CRC32 (4字节, 小端序)
        #     原始数据长度 (4字节, 小端序)
        gzip_footer = struct.pack('<II', crc32, original_size)
        
        # 组装完整字节流
        full_gzip_bytes = gzip_header + deflated_data + gzip_footer
        
        # # 5. 转换为“二进制字符串”（模拟 {'to': 'string'} 选项）
        # binary_string = full_gzip_bytes.decode('latin-1')

        compressed_data = base64.b64encode(full_gzip_bytes).decode('utf-8')
        
        # 6. AES加密（使用priId作为密钥）
        encrypted_data = self.aes_encrypt_ecb(compressed_data.encode("utf-8"), self._pri_id)
        # encrypted_data_b64 = base64.b64encode(encrypted_data).decode('utf-8')
        
        # 7. 构建最终请求体
        final_payload = {
            "appId": fingerprint_data.get("appId", "default"),
            "organization": self.organization,
            "ep": self._ep,  # RSA加密的UUID
            "data": encrypted_data,  # AES加密的压缩数据
            "os": "web",
            "encode": 5,    # 固定值，可能表示编码方式
            "compress": 2   # 固定值，可能表示压缩方式
        }
        
        return final_payload
    
    def send_to_server(self, url: str, custom_data: Dict = None, timeout: int = 30) -> Dict:
        """
        生成数据包并发送到指定服务器。
        
        :param url: 请求鉴权url ， 非发送至url，例如：获取武器api ：https://wiki.skland.com/endfield/catalog?typeMainId=1&typeSubId=2
        
        :param custom_data: 可选的额外数据
        :param timeout: 请求超时时间（秒）
        :return: 服务器响应
        """
        # 生成最终数据包
        payload = self.generate_final_payload(url,custom_data)
        
        # 设置请求头
        headers = {
            'Content-Type': 'application/json',
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/144.0.0.0 Safari/537.36 Edg/144.0.0.0',
        }
        
        # 发送POST请求
        response = requests.post(
            "https://fp-it.portal101.cn/deviceprofile/v4",
            json=payload,
            headers=headers,
            timeout=timeout
        )
        
        # 尝试解析JSON响应
        try:
            return response.json()
        except:
            return {"status_code": response.status_code, "text": response.text}

