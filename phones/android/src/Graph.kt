package phone

import java.lang.reflect.InvocationHandler
import java.lang.reflect.InvocationTargetException
import java.lang.reflect.Method
import java.lang.reflect.Proxy
import kotlin.reflect.KClass
import kotlin.reflect.KType
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.javaGetter
import kotlin.reflect.jvm.kotlinFunction
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.emptyFlow

/** Makes whatever app asks for, once: from [given] or by function of it, else app's own class, else does nothing. */
class Graph(private vararg val given: Any) {
    private val here = HashMap<Class<*>, Any>()
    inline fun <reified T : Any> get() = get(T::class.java) as T

    fun get(type: Class<*>): Any = here[type] ?: make(type).also { here[type] = it }

    private fun make(type: Class<*>): Any {
        given.find(type::isInstance)?.let { return it }
        for (one in given) {
            val by = one.javaClass.methods.find { it.returnType == type && it.declaringClass == one.javaClass } ?: continue
            return call { by.invoke(one, *fill(by.parameterTypes)) }
        }
        val own = if (type.isInterface) made[type] ?: return idle(type) else type
        val by = own.declaredConstructors.filter { !it.isSynthetic }.maxBy { it.parameterCount }
        return call { by.newInstance(*fill(by.parameterTypes)) }
    }

    private fun fill(types: Array<Class<*>>) = Array(types.size) { get(types[it]) }

    /** Interface that only joins others (VaultRepository) hands call on to one that has it. */
    fun idle(type: Class<*>): Any = Proxy.newProxyInstance(type.classLoader, arrayOf(type)) { self, method, args ->
        val with = args.orEmpty()
        when {
            method.declaringClass == Any::class.java ->
                when (method.name) {
                    "equals" -> self === with[0]
                    "hashCode" -> System.identityHashCode(self)
                    else -> "idle ${type.simpleName}"
                }
            method.isDefault -> InvocationHandler.invokeDefault(self, method, *with)
            method.declaringClass != type -> call { method.invoke(get(method.declaringClass), *with) }
            else -> nothing(result(method)) { "$method" }
        }
    }
}

private inline fun <T> call(what: () -> T): T =
    try {
        what()
    } catch (e: InvocationTargetException) {
        throw e.targetException
    }

private fun result(method: Method): KType? =
    method.kotlinFunction?.returnType ?: method.declaringClass.kotlin.memberProperties.find { it.javaGetter == method }?.returnType

/** Emptiest value of type. None = here is something that app needs after all. */
fun nothing(type: KType?, who: () -> String): Any? {
    if (type == null || type.isMarkedNullable) return null
    return when (type.classifier) {
        Unit::class -> Unit
        Boolean::class -> false
        Int::class -> 0
        Long::class -> 0L
        String::class -> ""
        List::class -> emptyList<Any>()
        Flow::class -> emptyFlow<Any>()
        SharedFlow::class -> MutableSharedFlow<Any>()
        StateFlow::class -> MutableStateFlow(nothing(type.arguments[0].type, who))
        else -> (type.classifier as? KClass<*>)?.java?.enumConstants?.first() ?: error("system/ lacks an answer to ${who()}")
    }
}
