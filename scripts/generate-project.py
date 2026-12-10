#!/usr/bin/env python3
"""Generate a dependency-free Xcode project with application, packet tunnel and Live Activity widget targets."""
import hashlib, pathlib, plistlib, sys
direct = "--direct" in sys.argv
project_name = "LocalProxyDirect" if direct else "LocalProxy"
root = pathlib.Path(__file__).resolve().parents[1]
objects = {}
def uid(s): return hashlib.sha1(s.encode()).hexdigest()[:24].upper()
def add(key, isa, **props):
    i=uid(key); objects[i]={'isa':isa,**props}; return i
def ref(path,kind): return add('file:'+path,'PBXFileReference',lastKnownFileType=kind,path=path,sourceTree='<group>')
shared=[ref('Shared/ProcessUsage.swift','sourcecode.swift'),ref('Shared/WireGuardQR.swift','sourcecode.swift'),ref('Shared/WireGuardPeer.swift','sourcecode.swift'),ref('Shared/Engine.swift','sourcecode.swift'),ref('Shared/Engine.h','sourcecode.c.h')]
activity=ref('Shared/LiveActivityAttributes.swift','sourcecode.swift')
app=[ref('App/LocalProxyApp.swift','sourcecode.swift'),ref('App/ContentView.swift','sourcecode.swift'),ref('App/LiveActivityController.swift','sourcecode.swift'),ref('App/LocalProxyIntents.swift','sourcecode.swift'),activity]
widget=[ref('Widget/LocalProxyWidgetBundle.swift','sourcecode.swift'),activity]
ext=[ref('Extension/PacketTunnelProvider.swift','sourcecode.swift')]
framework=ref('engine/build/LocalProxyEngine.xcframework','wrapper.xcframework')
products=[]; targets=[]
# (target name, source files, kind) where kind is 'app', 'tunnel' or 'widget'.
specs=[('LocalProxy',app+shared,'app')]+([] if direct else [('LocalProxyTunnel',ext+shared,'tunnel')])+[('LocalProxyWidget',widget,'widget')]
for name,files,kind in specs:
    isext=kind!='app'
    product=add(name+':product','PBXFileReference',explicitFileType='wrapper.app-extension' if isext else 'wrapper.application',path=name+('.appex' if isext else '.app'),sourceTree='BUILT_PRODUCTS_DIR');products.append(product)
    builds=[add(name+':build:'+f,'PBXBuildFile',fileRef=f) for f in files if objects[f]['path'].endswith('.swift')]
    source=add(name+':sources','PBXSourcesBuildPhase',buildActionMask=2147483647,files=builds,runOnlyForDeploymentPostprocessing=0)
    fwfiles=[] if kind=='widget' else [add(name+':framework','PBXBuildFile',fileRef=framework)]
    frameworks=add(name+':frameworks','PBXFrameworksBuildPhase',buildActionMask=2147483647,files=fwfiles,runOnlyForDeploymentPostprocessing=0)
    phases=[source,frameworks]
    if kind=='app':
        # Generate the app plist in DerivedData so the URL scheme works in both variants.
        info_script = r"""set -eu
cp "$SCRIPT_INPUT_FILE_0" "$SCRIPT_OUTPUT_FILE_0"
/usr/libexec/PlistBuddy -c 'Add :CFBundleURLTypes array' \
    -c 'Add :CFBundleURLTypes:0 dict' \
    -c 'Add :CFBundleURLTypes:0:CFBundleURLSchemes array' \
    -c 'Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string localproxy' "$SCRIPT_OUTPUT_FILE_0"
"""
        phases.insert(0,add(name+':app-info','PBXShellScriptBuildPhase',buildActionMask=2147483647,
                            files=[],inputPaths=['$(SRCROOT)/Config/App-Info.plist'],
                            outputPaths=['$(DERIVED_FILE_DIR)/LocalProxy-App-Info.plist'],
                            name='Register LocalProxy URL scheme',runOnlyForDeploymentPostprocessing=0,
                            shellPath='/bin/sh',shellScript=info_script))
    configs=[]
    for config in ['Debug','Release']:
        settings={'PRODUCT_BUNDLE_IDENTIFIER':'$(LP_BUNDLE_ID)'+{'app':'','tunnel':'.tunnel','widget':'.widget'}[kind],'PRODUCT_NAME':'$(TARGET_NAME)','SDKROOT':'iphoneos','SUPPORTED_PLATFORMS':'iphoneos iphonesimulator','IPHONEOS_DEPLOYMENT_TARGET':'16.0','TARGETED_DEVICE_FAMILY':'1','SWIFT_VERSION':'5.0','SWIFT_OBJC_BRIDGING_HEADER':'Shared/Engine.h','INFOPLIST_FILE':'Config/'+('Tunnel' if isext else 'App')+'-Info.plist','CODE_SIGN_STYLE':'Automatic','CODE_SIGN_ENTITLEMENTS':'Config/'+('Tunnel' if isext else 'App')+'.entitlements','OTHER_LDFLAGS':['$(inherited)','-lresolv'],'SWIFT_OPTIMIZATION_LEVEL':'-Onone' if config=='Debug' else '-O','ENABLE_USER_SCRIPT_SANDBOXING':'YES','CLANG_ENABLE_MODULES':'YES','DEBUG_INFORMATION_FORMAT':'dwarf' if config=='Debug' else 'dwarf-with-dsym','GENERATE_INFOPLIST_FILE':'NO'}
        if kind=='app':
            settings['INFOPLIST_FILE']='$(DERIVED_FILE_DIR)/LocalProxy-App-Info.plist'
        if direct and kind=='app':
            settings['CODE_SIGN_ENTITLEMENTS']='Config/Direct.entitlements'
            settings['SWIFT_ACTIVE_COMPILATION_CONDITIONS']='$(inherited) LP_DIRECT'
        if isext: settings.update({'APPLICATION_EXTENSION_API_ONLY':'YES','SKIP_INSTALL':'YES'})
        if kind=='widget':
            # Pure SwiftUI/ActivityKit: no engine, bridging header or entitlements.
            for k in ('SWIFT_OBJC_BRIDGING_HEADER','CODE_SIGN_ENTITLEMENTS','OTHER_LDFLAGS'): settings.pop(k)
            settings.update({'INFOPLIST_FILE':'Config/Widget-Info.plist','IPHONEOS_DEPLOYMENT_TARGET':'16.2','LD_RUNPATH_SEARCH_PATHS':['$(inherited)','@executable_path/Frameworks','@executable_path/../../Frameworks']})
        configs.append(add(name+config,'XCBuildConfiguration',baseConfigurationReference=uid('file:Config/Base.xcconfig'),buildSettings=settings,name=config))
    cfg=add(name+':configs','XCConfigurationList',buildConfigurations=configs,defaultConfigurationIsVisible=0,defaultConfigurationName='Release')
    targets.append(add(name+':target','PBXNativeTarget',buildConfigurationList=cfg,buildPhases=phases,buildRules=[],dependencies=[],name=name,productName=name,productReference=product,productType='com.apple.product-type.app-extension' if isext else 'com.apple.product-type.application'))
base=ref('Config/Base.xcconfig','text.xcconfig')
embedfiles=[];deps=[]
for i,(name,_,kind) in enumerate(specs):
    if kind=='app': continue
    # Keep the original object keys for the tunnel so existing IDs stay stable.
    key='' if kind=='tunnel' else ':'+name
    embedfiles.append(add('embed:file'+key,'PBXBuildFile',fileRef=products[i],settings={'ATTRIBUTES':['RemoveHeadersOnCopy']}))
    proxy=add('proxy'+key,'PBXContainerItemProxy',containerPortal=uid('project'),proxyType=1,remoteGlobalIDString=targets[i],remoteInfo=name)
    deps.append(add('dependency'+key,'PBXTargetDependency',target=targets[i],targetProxy=proxy))
embed=add('embed','PBXCopyFilesBuildPhase',buildActionMask=2147483647,dstPath='',dstSubfolderSpec=13,files=embedfiles,name='Embed App Extensions',runOnlyForDeploymentPostprocessing=0)
objects[targets[0]]['dependencies']=deps;objects[targets[0]]['buildPhases'].append(embed)
productgroup=add('products','PBXGroup',children=products,name='Products',sourceTree='<group>')
group=add('main','PBXGroup',children=list(dict.fromkeys(app+ext+widget+shared))+[base,framework,productgroup],sourceTree='<group>')
pconfigs=[add('project:'+name,'XCBuildConfiguration',buildSettings={'CLANG_ENABLE_MODULES':'YES'},name=name) for name in ['Debug','Release']]
pc=add('project:configs','XCConfigurationList',buildConfigurations=pconfigs,defaultConfigurationIsVisible=0,defaultConfigurationName='Release')
project=add('project','PBXProject',attributes={'LastUpgradeCheck':'1600'},buildConfigurationList=pc,compatibilityVersion='Xcode 14.0',developmentRegion='ko',hasScannedForEncodings=0,knownRegions=['ko','en','Base'],mainGroup=group,productRefGroup=productgroup,projectDirPath='',projectRoot='',targets=targets)
p=root/(project_name+'.xcodeproj');p.mkdir(exist_ok=True)
(p/'project.pbxproj').write_bytes(plistlib.dumps({'archiveVersion':'1','classes':{},'objectVersion':'56','objects':objects,'rootObject':project},sort_keys=False))
s=p/'xcshareddata/xcschemes';s.mkdir(parents=True,exist_ok=True)
(s/'LocalProxy.xcscheme').write_text(f'''<?xml version="1.0" encoding="UTF-8"?>
<Scheme LastUpgradeVersion="1600" version="1.3"><BuildAction parallelizeBuildables="YES" buildImplicitDependencies="YES"><BuildActionEntries><BuildActionEntry buildForTesting="YES" buildForRunning="YES" buildForProfiling="YES" buildForArchiving="YES" buildForAnalyzing="YES"><BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="{targets[0]}" BuildableName="LocalProxy.app" BlueprintName="LocalProxy" ReferencedContainer="container:{project_name}.xcodeproj"/></BuildActionEntry></BuildActionEntries></BuildAction><LaunchAction buildConfiguration="Debug" selectedDebuggerIdentifier="Xcode.DebuggerFoundation.Debugger.LLDB" selectedLauncherIdentifier="Xcode.IDEFoundation.Launcher.LLDB" launchStyle="0" useCustomWorkingDirectory="NO" ignoresPersistentStateOnLaunch="NO" debugDocumentVersioning="YES" allowLocationSimulation="YES"><BuildableProductRunnable runnableDebuggingMode="0"><BuildableReference BuildableIdentifier="primary" BlueprintIdentifier="{targets[0]}" BuildableName="LocalProxy.app" BlueprintName="LocalProxy" ReferencedContainer="container:{project_name}.xcodeproj"/></BuildableProductRunnable></LaunchAction><ProfileAction buildConfiguration="Release" shouldUseLaunchSchemeArgsEnv="YES" savedToolIdentifier="" useCustomWorkingDirectory="NO" debugDocumentVersioning="YES"/><AnalyzeAction buildConfiguration="Debug"/><ArchiveAction buildConfiguration="Release" revealArchiveInOrganizer="YES"/></Scheme>''')
