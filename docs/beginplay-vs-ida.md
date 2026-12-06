# 相机初始化函数：Ghidra CLI 与 IDA 对比

对照样本是一个带 PDB 的 Windows x64 相机初始化函数。下文的类型名、函数名和字段名均为示意，不对应原始样本。

第一期目标是把 PDB TPI 的类布局灌进 Ghidra，让 `this+偏移` 打成成员名。不改 `decompiler/cpp` 的 `PTRSUB` / `->` 打印。

## 改进点

| 项 | 之前 CLI | 现在 CLI | IDA |
|---|---|---|---|
| 函数原型 | `void InitializeCamera(int8 param_1)` | `void __thiscall InitializeCamera(SampleController *this)` | `__fastcall` + 带类型的 `this` 指针（与 CLI 的 Win64 调用约定一致） |
| 基类调用 | `BaseController::InitializeCamera()`（未显示 RCX 参数） | `BaseController::InitializeCamera((BaseController *)this)` | `BaseController::InitializeCamera(this)` |
| 当前对象成员 | `param_1 + offset` | `this->owner` | 同左 |
| 角色 / 相机 | 裸偏移 | `this->character` / `this->camera` | 同左 |
| 嵌套指针 | 无类型 | `owner->activeCamera` | 同左 |
| 视野角度（FOV） | 裸偏移 | `this->camera->fieldOfView`、`this->startFov` / `this->targetFov` | 有一处字段识别与 PDB TPI 不一致；CLI 按 TPI 布局还原 |
| 静态方法 | 名字带 `::` 时也会套用 `thiscall` | 不再插入隐式 `this` 参数 | 同左 |
| 直接调用名 | 曾只导入调用点附近的符号 | 用 PDB 为直接调用目标命名 | 可显示调用目标名 |

实现上对应：

1. TPI / IPI 懒索引（只按 type index 随机读，不把全库 LF 解码成对象）。
2. `S_GPROC32` 读 `typind`；`S_*PROC32_ID` 经 IPI `LF_MFUNC_ID` 转到 TPI `LF_MFUNCTION`。
3. `LF_BCLASS` 基类成员展平成同一个 `TypeStruct`；指针指向的类按深度 1～2 补全。
4. 无额外参数的方法 `setPieces` 锁 `this`；有参数的只设 `__thiscall` + RCX 类型建议。
5. MSVC fieldlist 同时识别旧版和新版 leaf 编码，避免遇到 `LF_ONEMETHOD` 后漏掉后续的 `LF_MEMBER`。

## 未改进点

以下能力未由本次 PDB 类型导入覆盖：

| 项 | 现在 CLI | IDA |
|---|---|---|
| 虚调用 | 通过虚表偏移间接调用，未解析方法名 | 可显示具名虚方法 |
| 宽字符串字面量 | 只显示地址 | 可显示字符串内容 |
| 全量 TPI | 只展开当前函数 this 类及其指针目标 | Hex-Rays 类型库更全 |
| 外部 PDB 栈 | 自研 MSF/TPI 子集 | IDA / Ghidra Java PDB / LLVM |

对照中还观察到以下差异：

| 项 | 现在 CLI | 说明 |
|---|---|---|
| 静态方法返回值类型 | 仍显示为 `int8`，后续访问显示为裸偏移 | PDB 有类型索引，但未将返回类型应用到 CLI 函数原型 |
| 设置对象成员 | 部分成员访问仍显示为裸偏移 | 未应用静态 getter 的返回类型，也未继续分析相关被调函数 |
| 位域 / 匿名 union | 显示位掩码或裸偏移 | IDA 可显示字节访问；当前 CLI 只保留首个重叠字段 |
| 局部变量名 | 使用生成名 | IDA 能为部分局部变量命名 |
| 枚举实参 | 显示整数 | IDA 可显示枚举常量名 |
| 模板实例名 | 可以显示部分模板类型 | 两边都可能与源码中的类型名不同 |
| 函数命名 | 使用 PDB 中的名称 | IDA 可能显示重命名后的符号 |
| 参数列表 | 有额外参数的方法不 `setInputLock`，TPI `LF_ARGLIST` 未灌入 | 只保证不裁掉真实参数 |
| PDB 局部 / 栈帧符号 | 无 | 过程符号只用于地址、名字、typind |

## 验证命令

用有权分析的可执行文件、匹配的 PDB 与目标函数名设置 `SAMPLE_EXE`、`SAMPLE_PDB` 和 `SAMPLE_FUNCTION`。

```bash
ghidra_cli decompile "$SAMPLE_EXE" \
  --pdb "$SAMPLE_PDB" \
  --function "$SAMPLE_FUNCTION"
```

检查 `this` 的直接成员和嵌套指针成员是否显示为字段名，而非裸偏移。虚表方法名和字符串字面量不在此验证范围内。
