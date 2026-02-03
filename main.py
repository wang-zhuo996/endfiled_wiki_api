from endfiled_wiki_api.token_manager import TokenManager
import json

def main():
    # 2. 创建生成器
    generator = TokenManager()
    
    # 3. 生成最终数据包
    final_data = generator.request("https://zonai.skland.com/web/v1/wiki/item/catalog?typeMainId=1&typeSubId=2")
    
    print("=== 生成的最终请求数据 ===")
    print(json.dumps(final_data, indent=2))


if __name__ == "__main__":
    main()
