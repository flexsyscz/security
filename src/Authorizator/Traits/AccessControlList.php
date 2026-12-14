<?php declare(strict_types=1);

namespace Flexsyscz\Security\Authorizator\Traits;

use Flexsyscz\Security\Authorizator\Attributes\RequiredPermission;
use Flexsyscz\Security\Authorizator\Permission;
use Nette;
use Nette\InvalidStateException;
use Nette\Utils\Strings;
use ReflectionAttribute;
use ReflectionClass;
use ReflectionFunctionAbstract;
use ReflectionMethod;


/**
 * Authorization of a presenter by the ACL. The presenter is the resource, privileges are given by #[RequiredPermission].
 *
 * - The received signal is checked first: the signal handler of the presenter, or the factory of the top-level
 *   component that receives it. It is allowed when it has no #[RequiredPermission] or the user has one of its privileges.
 * - The element (presenter class or its method) is allowed when the user has one of its privileges,
 *   or all privileges on the resource. A method without #[RequiredPermission] uses the privileges of the presenter class.
 *
 * @phpstan-require-extends Nette\Application\UI\Presenter
 * @phpstan-require-implements Nette\Security\Resource
 */
trait AccessControlList
{
	private Permission $acl;
	private bool $authorized = false;

	/** @var array<string, bool> signal method (lowercase) => authorized */
	private array $authorizedSignals = [];


	public function injectAuthorizator(Permission $acl): void
	{
		$this->acl = $acl;
	}


	public function checkPermissions(mixed $element): bool
	{
		try {
			$this->authorized = $this->getUser()->isLoggedIn()
				&& $this->aclCheckSignal()
				&& $this->aclCheckElement($element);
		} catch (InvalidStateException $e) {
			// unknown role or resource in the ACL
			$this->authorized = false;
			if (method_exists($this, 'flashError')) {
				$this->flashError($e->getMessage());
			}
		}

		return $this->authorized;
	}


	public function isAuthorized(): bool
	{
		return $this->authorized;
	}


	public function setAuthorized(bool $authorized): self
	{
		$this->authorized = $authorized;
		return $this;
	}


	private function aclCheckSignal(): bool
	{
		$signal = $this->getSignal();
		if ($signal === null) {
			return true;
		}

		[$receiver, $name] = $signal;
		$method = $receiver === ''
			? static::formatSignalMethod($name)
			: 'createComponent' . Strings::firstUpper(explode(Nette\ComponentModel\IComponent::NameSeparator, $receiver)[0]);

		return $this->authorizedSignals[strtolower($method)] ??= !method_exists($this, $method)
			|| $this->aclIsAllowedAny($this->aclGetPrivileges(new ReflectionMethod($this, $method)), true);
	}


	private function aclCheckElement(mixed $element): bool
	{
		$privileges = [];
		if ($element instanceof ReflectionClass || $element instanceof ReflectionFunctionAbstract) {
			$privileges = $this->aclGetPrivileges($element);
			if ($privileges === [] && $element instanceof ReflectionFunctionAbstract) {
				$privileges = $this->aclGetPrivileges(new ReflectionClass($this));
			}
		}

		return $this->aclIsAllowedAny($privileges, false) || $this->aclIsAllowed(Nette\Security\Authorizator::All);
	}


	/**
	 * @param  ReflectionClass<*>|ReflectionFunctionAbstract  $element
	 * @return list<string>
	 */
	private function aclGetPrivileges(ReflectionClass|ReflectionFunctionAbstract $element): array
	{
		$privileges = [];
		foreach ($element->getAttributes(RequiredPermission::class, ReflectionAttribute::IS_INSTANCEOF) as $attribute) {
			$privileges = [...$privileges, ...$attribute->newInstance()->privileges];
		}

		return $privileges;
	}


	/**
	 * @param  list<string>  $privileges
	 */
	private function aclIsAllowedAny(array $privileges, bool $default): bool
	{
		if ($privileges === []) {
			return $default;
		}

		foreach ($privileges as $privilege) {
			if ($this->aclIsAllowed($privilege)) {
				return true;
			}
		}

		return false;
	}


	private function aclIsAllowed(?string $privilege): bool
	{
		foreach ($this->getUser()->getRoles() as $role) {
			if ($this->acl->isAllowed($role, $this->getResourceId(), $privilege)) {
				return true;
			}
		}

		return false;
	}
}
