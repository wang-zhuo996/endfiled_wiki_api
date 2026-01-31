from .encrypt import DeviceFingerprintGenerator

import json 

# ====== 使用示例 ======
if __name__ == "__main__":
    # 1. 你的配置（从 _smConf 中获取）
    ORGANIZATION = "UWXspnCCJN4sfYlNfqps"  # 示例值，替换为你的实际值
    PUBLIC_KEY = """MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCmxMNr7n8ZeT0tE1R9j/mPixoinPkeM+k4VGIn
/s0k7N5rJAfnZ0eMER+QhwFvshzo0LNmeUkpR8uIlU/GEVr8mN28sKmwd2gpygqj0ePnBmOW4v0Z
VwbSYK+izkhVFk2V/doLoMbWy6b+UnA8mkjvg0iYWRByfRsK2gdl7llqCwIDAQAB"""
    
    # 2. 创建生成器
    generator = DeviceFingerprintGenerator(
        organization=ORGANIZATION,
        public_key_pem=PUBLIC_KEY
    )
    
    # generator._debug_set_predata("81869928-0ea6-44f2-a63e-1053c9c50693",
    #                              "c929e92cefc16506",
    #                              "dxz+1y5jSgLg9CPm1qfE6cEU5OgOv5MYeeF+3jyPzkzHBbMo9+B6dKO45ataPbIAuB7779TOEPNPjObmO60ViAIAkreIui/GaKpQbywz55bwyVCB3pJdSQEK5R/H/q66bYs8uLeKyw6xRfvzLK/nRWqlIkrQZQVqeF0VHG7YW20=")
    
    # 3. 生成最终数据包
    final_data = generator.send_to_server("https://wiki.skland.com/endfield/catalog?typeMainId=1&typeSubId=2")
    
    print("=== 生成的最终请求数据 ===")
    print(json.dumps(final_data, indent=2))
    # print(f"\nUUID: {generator._uuid}")
    # print(f"priId: {generator._pri_id}")
    # print(f"ep长度: {len(generator._ep)}")
    # print(f"data长度: {len(final_data['data'])}")
    
    # 4. 发送到服务器（可选）
    # TARGET_URL = "https://fp-it.portal101.cn/deviceprofile/v4"
    # response = generator.send_to_server(TARGET_URL)
    # print("\n=== 服务器响应 ===")
    # print(json.dumps(response, indent=2, ensure_ascii=False))