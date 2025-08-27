# -*- coding: utf-8 -*-
"""
Created on Wed Dec 20 14:49:44 2023

@author: ricky
"""



"""
que = 查詢項目
new = 新增(修改)項目
del = 刪除項目

news = 新增selection
dels = 刪除selection
"""

import configparser

class ConfigManager:
    def __init__(self, file_path):
        self.file_path = file_path
        self.config = configparser.ConfigParser()
        self.config.read(file_path, encoding='utf-8')

    def get_option(self, section, key, default=None):
        """
        取得配置文件中指定部分和鍵的值，如果未找到，返回預設值。
        """
        try:
            return self.config.get(section, key)
        except (configparser.NoSectionError, configparser.NoOptionError):
            return default

    def set_option(self, section, key, value):
        """
        設定配置文件中指定部分和鍵的值。
        """
        self.set_section(section)
        self.config.set(section, key, value)
        self.save_changes()

    def remove_option(self, section, key):
        """
        刪除配置文件中指定部分和鍵的值。
        """
        if self.config.has_option(section, key):
            self.config.remove_option(section, key)
            self.save_changes()

    def set_section(self, section):
        """
        設定配置文件中指定部分和鍵的值。
        """
        if not self.config.has_section(section):
            self.config.add_section(section)
        self.save_changes()
        
    def remove_section(self, section):
        """
        刪除配置文件中指定部分和鍵的值。
        """
        if self.config.has_section(section):
            self.config.remove_section(section)
            self.save_changes()

    def save_changes(self):
        """
        將變更保存回配置文件。
        """
        with open(self.file_path, 'w', encoding='utf-8') as config_file:
            self.config.write(config_file)
"""
# 示例用法
config_file_path = 'example.ini'
config_manager = ConfigManager(config_file_path)

# 設定配置文件中的值
config_manager.set_option('a', 'new_key', 'new_value')

# 設定配置文件中的值
config_manager.set_option('a', 'b', 'new_value')

# 設定配置文件中的值
config_manager.set_section('d')

# 設定配置文件中的值
config_manager.set_section('e')

# 設定配置文件中的值
config_manager.set_option('e', 'f', 'new_value')

# 取得配置文件中的值
value = config_manager.get_option('a', 'new_key')
print(f"Value in section 'a', key 'new_key': {value}")

# 取得配置文件中的值
value = config_manager.get_option('a', 'b')
print(f"Value in section 'a', key 'b': {value}")

# 取得配置文件中的值
value = config_manager.get_option('e', 'f')
print(f"Value in section 'e', key 'f': {value}")

# 刪除配置文件中的值
config_manager.remove_option('a', 'b')

# 刪除配置文件中的值
config_manager.remove_section('e')

"""